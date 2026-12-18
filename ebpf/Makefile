# Builds the CASSANDRA kernel probes and their loader. Needs: clang, libbpf-dev, libelf-dev, zlib1g-dev.
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/; s/ppc64le/powerpc/')
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null)
BUILD ?= build

all: $(BUILD)/cassandra.bpf.o $(BUILD)/cassandra-ebpf

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/cassandra.bpf.o: cassandra.bpf.c cassandra_event.h | $(BUILD)
	clang -O2 -g -target bpf -D__BPF__ -D__TARGET_ARCH_$(ARCH) \
		$(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -Wall -Werror -c $< -o $@

$(BUILD)/cassandra-ebpf: cassandra-ebpf.c cassandra_event.h | $(BUILD)
	gcc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -o $@ $< -lbpf -lelf -lz

clean:
	rm -rf $(BUILD)

.PHONY: all clean
