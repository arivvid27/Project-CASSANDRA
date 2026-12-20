# syntax=docker/dockerfile:1
# CASSANDRA runtime image. Build from the repository root:
#
#   docker build -f deploy/docker/Dockerfile -t cassandra:latest .
#   docker build -f deploy/docker/Dockerfile --build-arg WITH_TUI=0 -t cassandra:slim .
#
# Three stages: the C probe + helper, the Nuitka standalone binary, and a minimal runtime that holds
# only the compiled application, the helper and the shared libraries the helper links against.

# ---- 1. eBPF probe and helper -------------------------------------------------------------------
FROM debian:12-slim AS ebpf
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm gcc make libbpf-dev libelf-dev zlib1g-dev libc6-dev linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY ebpf/ ebpf/
RUN make -C ebpf

# ---- 2. Nuitka standalone build -----------------------------------------------------------------
FROM python:3.12-slim-bookworm AS app
ARG WITH_TUI=1
ARG VERSION=0.0.0
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev patchelf ccache \
    && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir nuitka ordered-set zstandard psutil cryptography \
    && if [ "$WITH_TUI" = 1 ]; then python -m pip install --no-cache-dir textual; fi
WORKDIR /src
COPY main.py ./
COPY core/ core/
COPY telemetry/ telemetry/
COPY ui/ ui/
RUN set -eu; \
    extra="--nofollow-import-to=ui,textual"; \
    if [ "$WITH_TUI" = 1 ]; then extra="--include-package=ui --include-package=textual --include-package-data=textual --include-package=rich"; fi; \
    python -m nuitka --standalone --assume-yes-for-downloads --remove-output \
        --output-dir=/out --output-filename=cassandra \
        --include-package=core --include-package=telemetry \
        --nofollow-import-to=pytest,tests,tools,laya,torch,numpy \
        $extra main.py

# ---- 3. runtime ---------------------------------------------------------------------------------
FROM debian:12-slim
ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="CASSANDRA" \
      org.opencontainers.image.description="Embedded threat-hunting and containment agent for rogue AI workflows" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="BUSL-1.1"
RUN apt-get update && apt-get install -y --no-install-recommends libbpf1 libelf1 zlib1g libcap2-bin ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=app /out/main.dist/ /opt/cassandra/
COPY --from=ebpf /src/ebpf/build/cassandra-ebpf /src/ebpf/build/cassandra.bpf.o /src/ebpf/build/cassandra-hard.bpf.o /opt/cassandra/bin/
RUN chmod 0750 /opt/cassandra/bin/cassandra-ebpf \
    && setcap cap_bpf,cap_perfmon+ep /opt/cassandra/bin/cassandra-ebpf \
    && ln -s /opt/cassandra/cassandra /usr/local/bin/cassandra \
    && install -d -m 0700 /var/lib/cassandra/vault /var/lib/cassandra/state /etc/cassandra

# Root inside the container, but holding only the four capabilities the deployment grants
# (BPF, PERFMON, KILL, SYS_PTRACE): there is no CAP_DAC_OVERRIDE, CAP_SYS_ADMIN or CAP_NET_ADMIN.
# Containers do not give non-root users effective capabilities, so a non-root USER here would leave
# the daemon unable to attach probes or signal agents.
USER 0:0
ENV CASSANDRA_VAULT_DIR=/var/lib/cassandra/vault \
    CASSANDRA_LICENSE=/etc/cassandra/license.json \
    CASSANDRA_EBPF_NO_SUDO=1 \
    CASSANDRA_EXPORT=stdout,metrics=0.0.0.0:9464 \
    CASSANDRA_SCORER=heuristic \
    HOME=/var/lib/cassandra \
    XDG_STATE_HOME=/var/lib/cassandra/state
VOLUME ["/var/lib/cassandra"]
EXPOSE 9464
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/opt/cassandra/cassandra", "--healthcheck"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/opt/cassandra/cassandra"]
CMD ["--auto-discover", "--ebpf"]
