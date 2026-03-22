// SPDX-License-Identifier: GPL-2.0
// restrict_unlink.bpf.c — LSM BPF program that restricts file deletion
//
// Three BPF programs:
//   1. restrict_unlink (lsm.s/path_unlink) — main policy enforcement
//   2. track_fork (tp_btf/sched_process_fork) — child process tracking
//   3. track_exit (tp_btf/sched_process_exit) — cleanup on exit
//
// Supports two targeting modes:
//   - PID mode: target a specific PID and all its descendants
//   - EXE mode: target any process matching an executable (by inode)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_PATH_LEN  256
#define MAX_ENTRIES   1024

// Operation modes
#define MODE_PID  0
#define MODE_EXE  1
#define MODE_BOTH 2

// Runtime configuration
struct config {
	__u8 mode;            // MODE_PID, MODE_EXE, or MODE_BOTH
};

// Executable identity (inode + device) for exe-path matching
struct exe_id {
	__u64 ino;
	__u32 dev;
};

// --- Maps ---

// Target PIDs (populated by userspace and track_fork)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u32);
	__type(value, __u8);
} target_pids SEC(".maps");

// Target executable identity (inode + device)
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exe_id);
} target_exe SEC(".maps");

// Allowed directory prefix (e.g. "/tmp/sandbox/")
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[MAX_PATH_LEN]);
} allowed_dir SEC(".maps");

// Configuration
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config_map SEC(".maps");

// Per-CPU heap for path buffer (avoids stack overflow)
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[MAX_PATH_LEN]);
} heap SEC(".maps");

// --- Helper: bounded string prefix comparison ---
static __always_inline int str_has_prefix(const char *s, const char *prefix, int max_len)
{
	for (int i = 0; i < max_len; i++) {
		if (prefix[i] == '\0')
			return 1;  // entire prefix matched
		if (s[i] != prefix[i])
			return 0;
	}
	return 1;
}

// --- Helper: bounded string length ---
static __always_inline int str_len(const char *s, int max_len)
{
	for (int i = 0; i < max_len; i++) {
		if (s[i] == '\0')
			return i;
	}
	return max_len;
}

// --- Helper: check if current process exe matches target ---
static __always_inline int is_target_exe(struct exe_id *target)
{
	struct task_struct *task = bpf_get_current_task_btf();

	// Read mm -> exe_file -> f_inode -> {i_ino, i_sb->s_dev}
	struct mm_struct *mm = BPF_CORE_READ(task, mm);
	if (!mm)
		return 0;  // kernel thread
	struct file *exe_file = BPF_CORE_READ(mm, exe_file);
	if (!exe_file)
		return 0;
	__u64 ino = BPF_CORE_READ(exe_file, f_inode, i_ino);
	__u32 dev = BPF_CORE_READ(exe_file, f_inode, i_sb, s_dev);

	return (ino == target->ino && dev == target->dev);
}

// --- Program 1: Main policy enforcement ---

SEC("lsm.s/path_unlink")
int BPF_PROG(restrict_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
	// Respect prior LSM denials
	if (ret != 0)
		return ret;

	// Load configuration
	__u32 zero = 0;
	struct config *cfg = bpf_map_lookup_elem(&config_map, &zero);
	if (!cfg)
		return 0;

	int is_target = 0;

	// --- PID-based check (cheap: single hash lookup) ---
	if (cfg->mode == MODE_PID || cfg->mode == MODE_BOTH) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		__u8 *val = bpf_map_lookup_elem(&target_pids, &pid);
		if (val)
			is_target = 1;
	}

	// --- EXE-based check (inode + device comparison) ---
	if (!is_target && (cfg->mode == MODE_EXE || cfg->mode == MODE_BOTH)) {
		struct exe_id *target = bpf_map_lookup_elem(&target_exe, &zero);
		if (target && is_target_exe(target))
			is_target = 1;
	}

	if (!is_target)
		return 0;  // not a target — allow

	// --- Directory prefix check ---
	char *allowed = bpf_map_lookup_elem(&allowed_dir, &zero);
	if (!allowed)
		return -1;  // EPERM — no allowed dir configured

	// Use per-CPU heap for the path buffer
	char *dir_path = bpf_map_lookup_elem(&heap, &zero);
	if (!dir_path)
		return -1;

	// Get parent directory path
	int err = bpf_d_path((struct path *)dir, dir_path, MAX_PATH_LEN);
	if (err < 0)
		return -1;  // EPERM — cannot determine path

	// Append '/' if missing for prefix matching
	int dlen = str_len(dir_path, MAX_PATH_LEN - 2);
	if (dlen > 0 && dlen < MAX_PATH_LEN - 1 && dir_path[dlen - 1] != '/') {
		dir_path[dlen] = '/';
		dir_path[dlen + 1] = '\0';
	}

	// Check: dir_path must start with allowed_dir
	if (str_has_prefix(dir_path, allowed, MAX_PATH_LEN)) {
		bpf_printk("restrict_unlink: ALLOW dir=%s", dir_path);
		return 0;
	}

	bpf_printk("restrict_unlink: DENY dir=%s", dir_path);
	return -1;  // EPERM
}

// --- Program 2: Track child processes on fork ---

SEC("tp_btf/sched_process_fork")
int BPF_PROG(track_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ppid = BPF_CORE_READ(parent, tgid);
	__u8 *val = bpf_map_lookup_elem(&target_pids, &ppid);
	if (!val)
		return 0;

	__u32 cpid = BPF_CORE_READ(child, tgid);
	__u8 enabled = 1;
	bpf_map_update_elem(&target_pids, &cpid, &enabled, BPF_ANY);
	bpf_printk("track_fork: parent=%d -> child=%d", ppid, cpid);
	return 0;
}

// --- Program 3: Clean up PIDs on process exit ---

SEC("tp_btf/sched_process_exit")
int BPF_PROG(track_exit, struct task_struct *task)
{
	__u32 pid = BPF_CORE_READ(task, tgid);
	bpf_map_delete_elem(&target_pids, &pid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
