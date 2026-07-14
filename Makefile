# ttymon — eBPF TTY monitor
#
# Standalone userspace binary with BPF object embedded via libbpf skeleton.
# STATIC=1 attempts a fully static link (may fail if distro libelf.a is incomplete).

CLANG       ?= clang
CC          ?= gcc
BPFTOOL     ?= bpftool
ARCH        ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
MULTIARCH   := $(shell dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || echo x86_64-linux-gnu)
SRC_DIR     := src
INC_DIR     := include
OUT_DIR     := build
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

STATIC      ?= 0

BPF_CFLAGS  := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
               -I$(INC_DIR) -I$(SRC_DIR) \
               -Wall -Wno-unused-value -Wno-pointer-sign \
               -Wno-compare-distinct-pointer-types \
               -Wno-missing-declarations \
               -fno-stack-protector

USER_CFLAGS := -g -O2 -Wall -Wextra -I$(INC_DIR) -I$(SRC_DIR) -I$(OUT_DIR)

ifeq ($(STATIC),1)
USER_LDFLAGS := -static -L/usr/lib/$(MULTIARCH) -lbpf -lelf -lz -lzstd -lpthread -ldl -lm
else
USER_LDFLAGS := -L/usr/lib/$(MULTIARCH) -lbpf -lelf -lz -lzstd -lpthread
endif

.PHONY: all clean run static vmlinux

all: $(OUT_DIR)/ttymon

static:
	$(MAKE) STATIC=1 all

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(INC_DIR):
	mkdir -p $(INC_DIR)

# Generate CO-RE types from the running kernel BTF
$(INC_DIR)/vmlinux.h: $(VMLINUX_BTF) | $(INC_DIR)
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

vmlinux: $(INC_DIR)/vmlinux.h

$(OUT_DIR)/ttymon.bpf.o: $(SRC_DIR)/ttymon.bpf.c $(SRC_DIR)/ttymon.h $(INC_DIR)/vmlinux.h | $(OUT_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUT_DIR)/ttymon.skel.h: $(OUT_DIR)/ttymon.bpf.o
	$(BPFTOOL) gen skeleton $< name ttymon > $@

$(OUT_DIR)/ttymon: $(SRC_DIR)/ttymon.c $(OUT_DIR)/ttymon.skel.h $(SRC_DIR)/ttymon.h
	$(CC) $(USER_CFLAGS) $< -o $@ $(USER_LDFLAGS)
	@file $@
	@echo "Built $@"

clean:
	rm -rf $(OUT_DIR)
	rm -f $(INC_DIR)/vmlinux.h

DEVICE ?= ttyUSB0
run: $(OUT_DIR)/ttymon
	sudo $(OUT_DIR)/ttymon -d $(DEVICE) -x
