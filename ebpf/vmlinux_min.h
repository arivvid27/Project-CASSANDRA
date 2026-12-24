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
	const unsigned char *name;
};

struct inode;

struct dentry {
	struct qstr d_name;
	struct dentry *d_parent;
	struct inode *d_inode;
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

struct sock_common {
	unsigned short skc_family;
};

struct sock {
	struct sock_common __sk_common;
};

struct socket {
	struct sock *sk;
};

struct msghdr {
	void *msg_name;
	int msg_namelen;
};

struct ns_common {
	unsigned int inum;
};

struct pid_namespace {
	struct ns_common ns;
};

struct upid {
	int nr;
	struct pid_namespace *ns;
};

struct pid {
	unsigned int level;
	struct upid numbers[1];
};

typedef struct { int counter; } atomic_t;

struct signal_struct {
	atomic_t live;
};

struct task_struct {
	int pid;
	int tgid;
	struct pid *thread_pid;
	struct task_struct *group_leader;
	struct signal_struct *signal;
};

struct kernel_siginfo;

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
