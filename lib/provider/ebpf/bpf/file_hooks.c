// SPDX-License-Identifier: GPL-2.0
// file_hooks.c — file creation (Event ID 11) from fentry on the LSM hook
// security_file_open.
//
// Every open of a file passes this hook, whatever the entry point: open,
// openat, openat2, creat, 32-bit (compat) callers, io_uring. It reports the
// opens that created a file (the kernel has set FMODE_CREATED) or overwrite
// an existing regular file (opened for writing with O_TRUNC). Appends and
// other write opens of existing files, and "> /dev/null", produce nothing.
// The path is rebuilt from the file's own mount and dentry (aurora_path.h):
// canonical, and independent of the process's cwd or of /proc, which may be
// gone by the time userland looks.
//
// O_TRUNC is still in f_flags here: do_dentry_open clears it only after
// security_file_open and ->open() (checked in v5.8 and v6.18). The
// truncation itself comes later (do_open: vfs_open, then handle_truncate),
// so an overwrite is reported before it happens and is reported even if the
// truncation does not happen after all (rare: an LSM refusing the open after
// this program ran or refusing security_path_truncate, an I/O error).
//
// One open, one event: a file created with O_CREAT|O_TRUNC is reported once
// (as a creation). Overlayfs opens the backing file without O_TRUNC, so a
// container overwrite is reported once, with the container's path. FUSE
// passthrough (6.9+) opens its backing file with the caller's flags, so an
// overwrite there may also be reported under the backing file's path.
//
// This runs on every open on the host. Read-only opens of existing files,
// the vast majority, leave after one load and one test; write opens of
// existing files without O_TRUNC after a second load. Only reported opens
// pay for the self check and the path walk.
//
// Built twice like audit_hooks.c: default (bpf_loop path walk, 5.17+) and
// -DAURORA_LEGACY (8 unrolled steps; deeper paths are flagged partial).
// Paths longer than the record (511 bytes) keep their end and are flagged
// partial too.
// Where neither loads or attaches, userland falls back to file_monitor.c.

//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "aurora_path.h"
#include "aurora_task.h"
#include "file_event.h"

SEC("fentry/security_file_open")
int BPF_PROG(file_create_hook, struct file *file)
{
	__u32 fmode = file->f_mode;
	if (!(fmode & (FMODE_CREATED | FMODE_WRITE)))
		return 0;
	if (!(fmode & FMODE_CREATED)) {
		// An existing file opened for writing: only an overwrite counts.
		if (!(file->f_flags & O_TRUNC))
			return 0;
		// O_TRUNC on a device or FIFO truncates nothing ("> /dev/null").
		if ((BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFREG)
			return 0;
	}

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
	set_process_identity(e);
	e->dfd = 0;
	e->open_flags = file->f_flags;
	e->flags = FILE_F_KERNEL_PATH;

	__u32 complete = 0;
	// A path longer than the record keeps its end: the file name is what
	// rules and IOCs test.
	e->filename_len = ap_resolve_tail(BPF_CORE_READ(file, f_path.mnt), BPF_CORE_READ(file, f_path.dentry),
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
