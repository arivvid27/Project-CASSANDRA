/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The few kernel types cassandra-hard.bpf.c reads, declared by hand. With preserve_access_index
 * every field access is a CO-RE relocation that libbpf resolves against the running kernel's BTF
 * by name, so only the names and the field types must be right, not the offsets or the rest of
 * the struct. This avoids needing bpftool (and a full vmlinux.h) on the build host.
 */
#ifndef CASSANDRA_VMLINUX_MIN_H
#define CASSANDRA_VMLINUX_MIN_H

#include <linux/types.h>
#include <linux/bpf.h>
#include <asm/ptrace.h> /* struct pt_regs for BPF_KPROBE */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

typedef struct { u32 val; } kuid_t;
typedef struct { u64 val; } kernel_cap_t;

struct qstr {
	u32 hash;
	u32 len;
};

struct dentry {
	struct qstr d_name;
};

struct path {
	void *mnt;
	struct dentry *dentry;
};

struct super_block {
	u32 s_dev;
};

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
};

struct file {
	struct path f_path;
	struct inode *f_inode;
	unsigned int f_flags;
	unsigned int f_mode;
};

struct socket;

struct sockaddr {
	unsigned short sa_family;
	char sa_data[14];
};

struct in_addr_k { u32 s_addr; };
struct in6_addr_k { u8 s6_addr[16]; };

struct sockaddr_in {
	unsigned short sin_family;
	u16 sin_port;
	struct in_addr_k sin_addr;
};

struct sockaddr_in6 {
	unsigned short sin6_family;
	u16 sin6_port;
	u32 sin6_flowinfo;
	struct in6_addr_k sin6_addr;
};

struct sockaddr_un {
	unsigned short sun_family;
	char sun_path[108];
};

struct cred {
	kuid_t euid;
	kernel_cap_t cap_effective;
};

#pragma clang attribute pop

#endif
