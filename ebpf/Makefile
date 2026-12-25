# Builds the CASSANDRA kernel probes and their loader. Needs: clang, libbpf-dev, libelf-dev, zlib1g-dev.
# cassandra-hard.bpf.o (hooks on kernel security functions, see docs/ebpf.md) needs only the same tools.
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/; s/ppc64le/powerpc/')
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null)
BUILD ?= build
BPFFLAGS = -O2 -g -target bpf -D__BPF__ -D__TARGET_ARCH_$(ARCH) $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -Wall -Werror

all: $(BUILD)/cassandra.bpf.o $(BUILD)/cassandra-hard.bpf.o $(BUILD)/cassandra-policy.bpf.o $(BUILD)/cassandra-ebpf

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/cassandra.bpf.o: cassandra.bpf.c cassandra_event.h cassandra_loss.h | $(BUILD)
	clang $(BPFFLAGS) -c $< -o $@

$(BUILD)/cassandra-hard.bpf.o: cassandra-hard.bpf.c cassandra_event.h cassandra_loss.h vmlinux_min.h | $(BUILD)
	clang $(BPFFLAGS) -c $< -o $@

$(BUILD)/cassandra-policy.bpf.o: cassandra-policy.bpf.c cassandra_event.h cassandra_policy.h vmlinux_min.h | $(BUILD)
	clang $(BPFFLAGS) -c $< -o $@

$(BUILD)/cassandra-ebpf: cassandra-ebpf.c cassandra_event.h cassandra_policy.h | $(BUILD)
	gcc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -o $@ $< -pthread -lbpf -lelf -lz

clean:
	rm -rf $(BUILD)

.PHONY: all clean
