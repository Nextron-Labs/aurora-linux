// SPDX-License-Identifier: GPL-2.0
// file_monitor.c — file creation (Event ID 11) from the open syscall
// tracepoints: the fallback for kernels where file_hooks.c cannot attach to
// security_file_open (e.g. arm64 before 6.0, which has no BPF trampoline).
//
// sys_enter_{openat,open,creat,openat2} remember the name pointer, flags and
// directory fd of opens that may create a file (O_CREAT). sys_exit_* looks
// the returned fd up in the task's file table and emits the event only if
// this open created the file (FMODE_CREATED), then reads the name from user
// memory. Userland resolves relative names against the cwd or dfd
// (procfs.go resolveFilename).
//
// Not seen here: 32-bit (compat) callers, which the syscall tracepoints skip,
// and io_uring opens. open and creat do not exist on arm64; userland attaches
// the tracepoints that exist.

//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "file_event.h"

#define O_WRONLY  01
#define O_CREAT   0100
#define O_TRUNC   01000
#define AT_FDCWD  -100

// In-flight opens that may create a file, keyed by pid_tgid.
struct open_args {
	__u64 filename; // user pointer, read on success only
	__s32 dfd;
	__u32 flags;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct open_args);
} open_args SEC(".maps");

static __always_inline int record_open(__s32 dfd, __u64 filename, __u32 flags)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 pid = id >> 32;
	if (bpf_map_lookup_elem(&self_pids, &pid))
		return 0;

	struct open_args a = {
		.filename = filename,
		.dfd = dfd,
		.flags = flags,
	};
	if (bpf_map_update_elem(&open_args, &id, &a, BPF_ANY) != 0)
		file_count_lost(); // table full: this creation would go unreported
	return 0;
}

static __always_inline int enter_open(__s32 dfd, __u64 filename, __u32 flags)
{
	// Cheap test first: this runs for every open on the host.
	if (!(flags & O_CREAT))
		return 0;
	return record_open(dfd, filename, flags);
}

// fd_created reports whether the file behind the fd an open just returned
// was created by that open: 1 yes, 0 no (it already existed), -1 unknown.
static __always_inline int fd_created(long fd)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	if (!fdt)
		return -1;
	if ((__u64)fd >= BPF_CORE_READ(fdt, max_fds))
		return -1;
	struct file **fds = BPF_CORE_READ(fdt, fd);
	struct file *f = NULL;
	if (!fds || bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]) != 0 || !f)
		return -1;
	unsigned int mode = 0;
	if (bpf_core_read(&mode, sizeof(mode), &f->f_mode) != 0)
		return -1;
	return (mode & FMODE_CREATED) ? 1 : 0;
}

static __always_inline int exit_open(long ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct open_args *p = bpf_map_lookup_elem(&open_args, &id);
	if (!p)
		return 0;
	// Copy before deleting: once deleted, the element can be reused by an
	// update on another CPU.
	struct open_args a = *p;
	bpf_map_delete_elem(&open_args, &id);

	if (ret < 0)
		return 0;
	__u32 flags = 0;
	int created = fd_created(ret);
	if (created == 0)
		return 0;
	if (created < 0)
		flags |= FILE_F_UNVERIFIED;

	__u32 zero = 0;
	struct file_event *e = bpf_map_lookup_elem(&file_scratch, &zero);
	if (!e)
		return 0;
	int n = bpf_probe_read_user_str(e->filename, sizeof(e->filename), (const char *)a.filename);
	if (n <= 0) {
		file_count_lost(); // name unmapped or not resident: cannot report it
		return 0;
	}
	e->filename_len = n;
	e->timestamp_ns = bpf_ktime_get_ns();
	e->pid = id >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->dfd = a.dfd;
	e->open_flags = a.flags;
	e->flags = flags;
	file_submit(e);
	return 0;
}

// openat(dfd, filename, flags, mode)
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
	return enter_open((__s32)ctx->args[0], ctx->args[1], (__u32)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_exit_openat")
int trace_exit_openat(struct trace_event_raw_sys_exit *ctx)
{
	return exit_open(ctx->ret);
}

// open(filename, flags, mode): musl on x86-64 implements open()/fopen() with it.
SEC("tracepoint/syscalls/sys_enter_open")
int trace_enter_open(struct trace_event_raw_sys_enter *ctx)
{
	return enter_open(AT_FDCWD, ctx->args[0], (__u32)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_exit_open")
int trace_exit_open(struct trace_event_raw_sys_exit *ctx)
{
	return exit_open(ctx->ret);
}

// creat(pathname, mode) = open(pathname, O_CREAT|O_WRONLY|O_TRUNC, mode);
// glibc's creat() uses it on x86-64.
SEC("tracepoint/syscalls/sys_enter_creat")
int trace_enter_creat(struct trace_event_raw_sys_enter *ctx)
{
	return enter_open(AT_FDCWD, ctx->args[0], O_CREAT | O_WRONLY | O_TRUNC);
}

SEC("tracepoint/syscalls/sys_exit_creat")
int trace_exit_creat(struct trace_event_raw_sys_exit *ctx)
{
	return exit_open(ctx->ret);
}

// openat2(dfd, filename, struct open_how *how, size): flags are how->flags.
SEC("tracepoint/syscalls/sys_enter_openat2")
int trace_enter_openat2(struct trace_event_raw_sys_enter *ctx)
{
	__u64 flags = 0;
	if (bpf_probe_read_user(&flags, sizeof(flags), (const void *)ctx->args[2]) != 0)
		// Not readable without faulting: whether it creates is decided on
		// exit (FMODE_CREATED) alone.
		return record_open((__s32)ctx->args[0], ctx->args[1], 0);
	return enter_open((__s32)ctx->args[0], ctx->args[1], (__u32)flags);
}

SEC("tracepoint/syscalls/sys_exit_openat2")
int trace_exit_openat2(struct trace_event_raw_sys_exit *ctx)
{
	return exit_open(ctx->ret);
}

char LICENSE[] SEC("license") = "GPL";
