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

struct vfsmount {
	struct dentry *mnt_root;
};

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
};

struct mount {
	struct mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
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

struct in6_addr_k { u8 s6_addr[16]; };

struct sock_common {
	u32 skc_daddr;
	u32 skc_rcv_saddr;
	u16 skc_dport; /* network order */
	u16 skc_num; /* host order */
	unsigned short skc_family;
	unsigned char skc_state;
	struct in6_addr_k skc_v6_daddr;
	struct in6_addr_k skc_v6_rcv_saddr;
};

struct sock {
	struct sock_common __sk_common;
	u16 sk_protocol; /* a bitfield on some kernels: read it with BPF_CORE_READ_BITFIELD_PROBED */
	u64 sk_cookie_unused;
};

struct tcp_sock {
	struct sock inet_conn_sk_unused;
	u64 bytes_received;
	u64 bytes_sent;
	u64 bytes_acked;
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

struct user_namespace { struct ns_common ns; };
struct uts_namespace { struct ns_common ns; };
struct ipc_namespace { struct ns_common ns; };
struct mnt_namespace { struct ns_common ns; };
struct net { struct ns_common ns; };
struct cgroup_namespace { struct ns_common ns; };
struct time_namespace { struct ns_common ns; };

struct nsproxy {
	struct uts_namespace *uts_ns;
	struct ipc_namespace *ipc_ns;
	struct mnt_namespace *mnt_ns;
	struct pid_namespace *pid_ns_for_children;
	struct net *net_ns;
	struct time_namespace *time_ns;
	struct cgroup_namespace *cgroup_ns;
};

struct fdtable {
	unsigned int max_fds;
	struct file **fd;
};

struct files_struct {
	struct fdtable *fdt;
};

struct mm_struct {
	struct file *exe_file;
};

struct task_struct {
	int pid;
	int tgid;
	struct pid *thread_pid;
	struct task_struct *group_leader;
	struct task_struct *real_parent;
	struct signal_struct *signal;
	struct files_struct *files;
	struct nsproxy *nsproxy;
	struct mm_struct *mm;
	const struct cred *cred;
	kuid_t loginuid;
	u64 start_boottime;
};

struct kernel_siginfo;

struct sockaddr {
	unsigned short sa_family;
	char sa_data[14];
};

struct in_addr_k { u32 s_addr; };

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
	kernel_cap_t cap_inheritable;
	kernel_cap_t cap_permitted;
	kernel_cap_t cap_effective;
	struct user_namespace *user_ns;
};

struct filename {
	const char *name;
};

struct linux_binprm {
	const char *filename;
};

#pragma clang attribute pop

#endif
