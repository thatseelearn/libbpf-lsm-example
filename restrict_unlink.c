// SPDX-License-Identifier: GPL-2.0
// restrict_unlink.c — Userspace loader for the LSM BPF program
//
// Usage:
//   sudo ./restrict_unlink -p <PID> -d <directory>
//   sudo ./restrict_unlink -e <executable_path> -d <directory>
//   sudo ./restrict_unlink -p <PID> -e <exe_path> -d <directory>
//
// -p mode: The target PID and all its child processes can only delete
//          files within <directory>. Child tracking is automatic.
// -e mode: Any process whose executable matches <exe_path> is restricted.
//          Works for processes that start after this program.
// Both -p and -e can be combined.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <bpf/libbpf.h>
#include "restrict_unlink.skel.h"

#define MAX_PATH_LEN 256

// Must match restrict_unlink.bpf.c
#define MODE_PID  0
#define MODE_EXE  1
#define MODE_BOTH 2

struct config {
	__u8 mode;
};

struct exe_id {
	__u64 ino;
	__u32 dev;
};

static volatile sig_atomic_t exiting = 0;

static void sig_handler(int sig)
{
	exiting = 1;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"\n"
		"Restrict file deletion for targeted processes to a specific directory.\n"
		"\n"
		"Options:\n"
		"  -p PID        Target process by PID (includes all child processes)\n"
		"  -e PATH       Target process by executable path (runtime matching)\n"
		"  -d DIRECTORY  Allowed directory for file deletion (required)\n"
		"  -h            Show this help message\n"
		"\n"
		"Examples:\n"
		"  %s -p 1234 -d /tmp/sandbox\n"
		"  %s -e /usr/bin/rm -d /tmp/sandbox\n"
		"  %s -p 1234 -e /usr/bin/rm -d /tmp/sandbox\n",
		prog, prog, prog, prog);
}

// Normalize path: resolve to absolute, ensure trailing '/' for directories
static int normalize_path(const char *path, char *out, size_t out_len, int add_slash)
{
	char resolved[PATH_MAX];

	if (!realpath(path, resolved)) {
		fprintf(stderr, "Cannot resolve path %s: %s\n", path, strerror(errno));
		return -1;
	}

	size_t len = strlen(resolved);
	if (len + 2 > out_len) {
		fprintf(stderr, "Path too long: %s\n", resolved);
		return -1;
	}

	strcpy(out, resolved);

	if (add_slash && out[len - 1] != '/') {
		out[len] = '/';
		out[len + 1] = '\0';
	}

	return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			    va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

int main(int argc, char **argv)
{
	struct restrict_unlink_bpf *skel = NULL;
	const char *exe_path = NULL;
	const char *dir_path = NULL;
	__u32 target_pid = 0;
	int err = 0;
	int opt;

	while ((opt = getopt(argc, argv, "p:e:d:h")) != -1) {
		switch (opt) {
		case 'p':
			target_pid = (__u32)atoi(optarg);
			break;
		case 'e':
			exe_path = optarg;
			break;
		case 'd':
			dir_path = optarg;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (!dir_path || (!target_pid && !exe_path)) {
		fprintf(stderr, "Error: -d is required, and either -p or -e must be specified\n\n");
		usage(argv[0]);
		return 1;
	}

	libbpf_set_print(libbpf_print_fn);

	// Open and load
	skel = restrict_unlink_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	err = restrict_unlink_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
		fprintf(stderr, "\nIs BPF LSM enabled? Check:\n");
		fprintf(stderr, "  cat /sys/kernel/security/lsm\n");
		fprintf(stderr, "It must include 'bpf'. See README.md for setup.\n");
		goto cleanup;
	}

	__u32 key = 0;

	// --- Set config ---
	struct config cfg = {0};
	if (target_pid && exe_path)
		cfg.mode = MODE_BOTH;
	else if (exe_path)
		cfg.mode = MODE_EXE;
	else
		cfg.mode = MODE_PID;

	err = bpf_map__update_elem(skel->maps.config_map, &key, sizeof(key),
				   &cfg, sizeof(cfg), BPF_ANY);
	if (err) {
		fprintf(stderr, "Failed to set config: %d\n", err);
		goto cleanup;
	}

	// --- Set allowed directory ---
	char allowed[MAX_PATH_LEN] = {0};
	if (normalize_path(dir_path, allowed, sizeof(allowed), 1) < 0) {
		err = 1;
		goto cleanup;
	}
	err = bpf_map__update_elem(skel->maps.allowed_dir, &key, sizeof(key),
				   allowed, sizeof(allowed), BPF_ANY);
	if (err) {
		fprintf(stderr, "Failed to set allowed directory: %d\n", err);
		goto cleanup;
	}
	printf("Allowed directory: %s\n", allowed);

	// --- Set target PID ---
	if (target_pid) {
		__u8 enabled = 1;
		err = bpf_map__update_elem(skel->maps.target_pids,
					   &target_pid, sizeof(target_pid),
					   &enabled, sizeof(enabled), BPF_ANY);
		if (err) {
			fprintf(stderr, "Failed to add PID %u: %d\n", target_pid, err);
			goto cleanup;
		}
		printf("Monitoring PID %u (and all child processes)\n", target_pid);
	}

	// --- Set target executable (by inode + device) ---
	if (exe_path) {
		char exe_resolved[PATH_MAX];
		if (!realpath(exe_path, exe_resolved)) {
			fprintf(stderr, "Cannot resolve %s: %s\n", exe_path, strerror(errno));
			err = 1;
			goto cleanup;
		}
		struct stat st;
		if (stat(exe_resolved, &st) < 0) {
			fprintf(stderr, "Cannot stat %s: %s\n", exe_resolved, strerror(errno));
			err = 1;
			goto cleanup;
		}
		// Convert st_dev to kernel's internal format (new_encode_dev)
		// Kernel: (major << 20) | minor
		// glibc stat: old encoding via makedev/major/minor
		__u32 kdev = (major(st.st_dev) << 20) | minor(st.st_dev);
		struct exe_id eid = {
			.ino = st.st_ino,
			.dev = kdev,
		};
		err = bpf_map__update_elem(skel->maps.target_exe, &key, sizeof(key),
					   &eid, sizeof(eid), BPF_ANY);
		if (err) {
			fprintf(stderr, "Failed to set target exe: %d\n", err);
			goto cleanup;
		}
		printf("Monitoring executable: %s (ino=%lu dev=%u)\n",
		       exe_resolved, (unsigned long)eid.ino, eid.dev);
	}

	// Attach all BPF programs
	err = restrict_unlink_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF programs: %d\n", err);
		goto cleanup;
	}

	printf("\nLSM policy active. Press Ctrl+C to stop.\n");
	printf("Trace log: sudo cat /sys/kernel/debug/tracing/trace_pipe\n\n");

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	while (!exiting)
		sleep(1);

	printf("\nDetaching LSM policy...\n");

cleanup:
	restrict_unlink_bpf__destroy(skel);
	return err != 0 ? 1 : 0;
}
