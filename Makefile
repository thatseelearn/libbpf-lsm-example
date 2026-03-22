# SPDX-License-Identifier: GPL-2.0

CLANG      ?= clang
BPFTOOL    ?= bpftool
ARCH       := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

APP         = restrict_unlink
BPF_SRC     = $(APP).bpf.c
BPF_OBJ     = $(APP).bpf.o
SKEL_HDR    = $(APP).skel.h
VMLINUX_H   = vmlinux.h
USER_SRC    = $(APP).c

CFLAGS      = -g -Wall -I.
LDFLAGS     = -lbpf -lelf -lz

# BPF program compile flags
BPF_CFLAGS  = -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)

.PHONY: all clean

all: $(APP)

# Step 1: Generate vmlinux.h from BTF
$(VMLINUX_H):
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# Step 2: Compile BPF program
$(BPF_OBJ): $(BPF_SRC) $(VMLINUX_H)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# Step 3: Generate skeleton header
$(SKEL_HDR): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

# Step 4: Compile userspace program
$(APP): $(USER_SRC) $(SKEL_HDR)
	$(CLANG) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f $(APP) $(BPF_OBJ) $(SKEL_HDR) $(VMLINUX_H)
