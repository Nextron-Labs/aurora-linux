// SPDX-License-Identifier: GPL-2.0
// file_hooks.c — file creation (Event ID 11) from fentry on the LSM hook
// security_file_open.
//
// Every open of a file passes this hook, whatever the entry point: open,
// openat, openat2, creat, 32-bit (compat) callers, io_uring. The kernel has
// set FMODE_CREATED on the file when this open created it, so opens with
// O_CREAT of a file that already existed ("> existing-file") produce
// nothing. The path is rebuilt from the file's own mount and dentry
// (aurora_path.h): canonical, and independent of the process's cwd or of
// /proc, which may be gone by the time userland looks.
//
// This runs on every open on the host: the common case is one load and a
// bit test. Opens that created a file are rare in comparison, and only they
// pay for the self check and the path walk.
//
// Built twice like audit_hooks.c: default (bpf_loop path walk, 5.17+) and
// -DAURORA_LEGACY (8 unrolled steps; deeper paths are flagged partial).
// Where neither loads or attaches, userland falls back to file_monitor.c.

//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "aurora_path.h"
#include "file_event.h"

SEC("fentry/security_file_open")
int BPF_PROG(file_create_hook, struct file *file)
{
	if (!(file->f_mode & FMODE_CREATED))
		return 0;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	if (bpf_map_lookup_elem(&self_pids, &pid))
		return 0;

	__u32 zero = 0;
	struct file_event *e = bpf_map_lookup_elem(&file_scratch, &zero);
	if (!e)
		return 0;
	e->timestamp_ns = bpf_ktime_get_ns();
	e->pid = pid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->dfd = 0;
	e->open_flags = BPF_CORE_READ(file, f_flags);
	e->flags = FILE_F_KERNEL_PATH;

	__u32 complete = 0;
	e->filename_len = ap_resolve(BPF_CORE_READ(file, f_path.mnt), BPF_CORE_READ(file, f_path.dentry),
				     NULL, e->filename, FILE_PATH, &complete);
	if (e->filename_len == 0) {
		file_count_lost();
		return 0;
	}
	if (!complete)
		e->flags |= FILE_F_PARTIAL;
	file_submit(e);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
