#!/usr/bin/env bash
# Install CASSANDRA from an unpacked release tarball (run it from inside the unpacked directory, as root).
#
#   sudo ./install.sh                       # /opt/cassandra, system user "cassandra", systemd unit (not started)
#   sudo ./install.sh --enable --start      # ... and start guarding now
#   sudo ./install.sh --prefix /srv/cassandra --user svc-cass --no-service
#
# Layout: /opt/cassandra/{cassandra,bin/cassandra-ebpf,bin/cassandra.bpf.o,...} owned by root;
#         /usr/local/bin/cassandra -> /opt/cassandra/cassandra; /etc/cassandra (config, license);
#         /var/lib/cassandra (vault + state, owned by the service user).
# Safe to run again to upgrade: configuration, license and the vault are never overwritten.
set -euo pipefail

PREFIX=/opt/cassandra
SVC_USER=cassandra
INSTALL_SERVICE=1
ENABLE=0
START=0
TRACEFS=auto   # auto | dac | none

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift ;;
        --user) SVC_USER="$2"; shift ;;
        --no-service) INSTALL_SERVICE=0 ;;
        --enable) ENABLE=1 ;;
        --start) START=1 ;;
        --tracefs) TRACEFS="$2"; shift ;;
        -h|--help) usage 0 ;;
        *) echo "unknown option $1" >&2; usage 2 ;;
    esac
    shift
done

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (sudo ./install.sh)"
[ "$(uname -s)" = Linux ] || die "Linux only"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -x "$SRC/cassandra" ] && [ -f "$SRC/bin/cassandra-ebpf" ] && [ -f "$SRC/bin/cassandra.bpf.o" ] \
    || die "run this from the unpacked release directory (cassandra, bin/cassandra-ebpf and bin/cassandra.bpf.o must be next to it)"
SHARE="$SRC/share/deploy/systemd"
[ -d "$SHARE" ] || SHARE="$SRC"   # running from a git checkout's deploy/systemd

command -v setcap >/dev/null || die "setcap not found (apt install libcap2-bin / dnf install libcap)"
[ "$(uname -r | cut -d. -f1)" -ge 5 ] || die "kernel $(uname -r) is too old (5.8+ needed for CAP_BPF)"

say "Service user"
if ! getent group "$SVC_USER" >/dev/null; then groupadd --system "$SVC_USER"; fi
if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SVC_USER" --home-dir /var/lib/cassandra --no-create-home \
        --shell /usr/sbin/nologin --comment "CASSANDRA agent containment" "$SVC_USER"
fi

say "Installing to $PREFIX"
NEW="${PREFIX}.new.$$"
rm -rf "$NEW"
mkdir -p "$NEW"
cp -a "$SRC/." "$NEW/"
rm -f "$NEW/install.sh" "$NEW/uninstall.sh"
cp "$SRC/install.sh" "$SRC/uninstall.sh" "$NEW/share/" 2>/dev/null || true
chown -R root:root "$NEW"
chmod -R go-w "$NEW"
# The helper is the only file carrying privilege: root-owned, runnable by the service group only, so an
# ordinary local user cannot use it to load BPF programs.
chown root:"$SVC_USER" "$NEW/bin/cassandra-ebpf"
chmod 0750 "$NEW/bin/cassandra-ebpf"
setcap cap_bpf,cap_perfmon+ep "$NEW/bin/cassandra-ebpf" || die "setcap failed (does $(dirname "$PREFIX") support extended attributes, and is it not mounted nosuid?)"
if [ -e "$PREFIX" ]; then rm -rf "${PREFIX}.prev"; mv "$PREFIX" "${PREFIX}.prev"; fi
mv "$NEW" "$PREFIX"
ln -sfn "$PREFIX/cassandra" /usr/local/bin/cassandra
getcap "$PREFIX/bin/cassandra-ebpf"
if grep -qw nosuid < <(findmnt -T "$PREFIX" -no OPTIONS); then
    warn "$PREFIX is on a nosuid mount: the kernel ignores file capabilities there. The systemd unit still works (it grants the capabilities itself), but running the helper directly will not."
fi

say "Configuration and state"
install -d -o root -g "$SVC_USER" -m 0750 /etc/cassandra
[ -e /etc/cassandra/cassandra.env ] || install -o root -g "$SVC_USER" -m 0640 "$SHARE/cassandra.env" /etc/cassandra/cassandra.env
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0700 /var/lib/cassandra /var/lib/cassandra/vault /var/lib/cassandra/state
[ -e /etc/cassandra/license.json ] || echo "note: no license file; running in open mode (all features). To use one: /etc/cassandra/license.json (cassandra --license-info checks it)"

if [ "$INSTALL_SERVICE" = 1 ]; then
    say "systemd unit"
    command -v systemctl >/dev/null || die "systemctl not found (use --no-service)"
    sed "s#/opt/cassandra#${PREFIX}#g; s#^User=cassandra#User=${SVC_USER}#; s#^Group=cassandra#Group=${SVC_USER}#" \
        "$SHARE/cassandra.service" > /etc/systemd/system/cassandra.service
    chmod 0644 /etc/systemd/system/cassandra.service

    mode="$(stat -c %a /sys/kernel/tracing 2>/dev/null || echo missing)"
    if [ "$mode" = missing ]; then
        warn "tracefs is not mounted at /sys/kernel/tracing; mount it (mount -t tracefs nodev /sys/kernel/tracing) or kernel telemetry will not start"
    elif [ "$TRACEFS" != none ] && [ $(( 0$mode & 05 )) -eq 0 ]; then
        # tracefs is root-only here, and the kernel probes are attached through it.
        say "tracefs is mode $mode: allowing the service CAP_DAC_READ_SEARCH (the helper drops it after attaching)"
        install -d /etc/systemd/system/cassandra.service.d
        cat > /etc/systemd/system/cassandra.service.d/10-tracefs.conf <<'DROPIN'
# tracefs (/sys/kernel/tracing) is readable by root only on this host. Reading it needs this one
# extra capability; cassandra-ebpf gives it up as soon as its probes are attached.
# Remove this file if you instead make tracefs group-readable:  mount -o remount,gid=cassandra,mode=0750 /sys/kernel/tracing
[Service]
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_DAC_READ_SEARCH
DROPIN
    fi
    systemctl daemon-reload
    [ "$ENABLE" = 1 ] && systemctl enable cassandra.service
    if [ "$START" = 1 ]; then systemctl restart cassandra.service; fi
fi

say "Installed $(cat "$PREFIX/VERSION" 2>/dev/null || echo cassandra)"
cat <<NEXT

Next steps
  1. License (optional, open mode runs without): cp your-license.json /etc/cassandra/license.json && chgrp $SVC_USER /etc/cassandra/license.json && chmod 0640 /etc/cassandra/license.json
                cassandra --machine-id        # the id to send for a machine-bound license
  2. Configure: edit /etc/cassandra/cassandra.env (CASSANDRA_MATCH_CMD: which processes to guard)
  3. Vault:     sudo -u $SVC_USER env CASSANDRA_VAULT_DIR=/var/lib/cassandra/vault cassandra --init-vault   # optional, encrypts incidents
  4. Run:       systemctl enable --now cassandra && journalctl -u cassandra -f
  5. Check:     systemctl show cassandra -p MainPID | cut -d= -f2 | xargs -I{} grep -E 'Cap(Eff|Prm)' /proc/{}/status
Docs: $PREFIX/share/docs/deployment.md
NEXT
