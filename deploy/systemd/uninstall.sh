#!/usr/bin/env bash
# Remove CASSANDRA. Keeps /etc/cassandra and the vault (your evidence) unless --purge is given.
#   sudo ./uninstall.sh [--prefix /opt/cassandra] [--user cassandra] [--purge]
set -euo pipefail
PREFIX=/opt/cassandra; SVC_USER=cassandra; PURGE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift ;;
        --user) SVC_USER="$2"; shift ;;
        --purge) PURGE=1 ;;
        *) echo "usage: $0 [--prefix DIR] [--user NAME] [--purge]" >&2; exit 2 ;;
    esac
    shift
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
if command -v systemctl >/dev/null; then
    systemctl disable --now cassandra.service 2>/dev/null || true
    rm -rf /etc/systemd/system/cassandra.service /etc/systemd/system/cassandra.service.d
    systemctl daemon-reload
fi
echo "Note: agents frozen by CASSANDRA stay frozen (SIGSTOP). Resume one with: kill -CONT <pid>"
rm -f /usr/local/bin/cassandra
rm -rf "$PREFIX" "${PREFIX}.prev"
if [ "$PURGE" = 1 ]; then
    rm -rf /etc/cassandra /var/lib/cassandra
    id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" || true
    getent group "$SVC_USER" >/dev/null && groupdel "$SVC_USER" || true
else
    echo "Kept /etc/cassandra and /var/lib/cassandra (the quarantine vault). Use --purge to delete them."
fi
