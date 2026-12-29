// SPDX-License-Identifier: GPL-2.0
// file_event.h — event layout and maps of the file-creation monitor, shared
// by file_hooks.c (security_file_open, preferred) and file_monitor.c (open
// syscall tracepoints, fallback). Userland loads one of the two objects, so
// both MUST define the same record: bpfFileEvent/decodeFileEvent in
// listener.go/decode.go mirror it (TestFileEventLayoutMatchesBTF checks).
//
// Like Sysmon's FileCreate, an event means an open created a file or
// overwrote an existing one: created it (FMODE_CREATED), or truncated an
// existing regular file it opened for writing (O_TRUNC). Appends, plain
// write opens, truncate(2)/ftruncate(2) and truncating opens of devices
// ("> /dev/null") are not events.

#ifndef AURORA_FILE_EVENT_H
#define AURORA_FILE_EVENT_H

#include <bpf/bpf_helpers.h>

#define FILE_PATH 512 // power of two (ap_resolve masks with it)

// Kernel f_mode bits (include/linux/fs.h; the same values from 4.19 to
// 6.18). FMODE_CREATED is set by lookup_open/atomic_open when this open
// created the file.
#define FMODE_WRITE   0x2
#define FMODE_CREATED 0x100000

#define O_ACCMODE 03
#define O_RDONLY  00
#define O_WRONLY  01
#define O_CREAT   0100
#define O_TRUNC   01000
#define S_IFMT    0170000
#define S_IFREG   0100000

// file_event.flags; MUST match fileFlag* in listener_file.go.
#define FILE_F_KERNEL_PATH 1 // filename is the absolute path resolved in-kernel
// ... but only its end: the walk stopped before the root (legacy kernels,
// very deep paths) or the path was longer than filename. The first
// component may be cut.
#define FILE_F_PARTIAL     2
// Tracepoints: the returned fd could not be checked, so the event is sent
// anyway (informational; userland treats it alike).
#define FILE_F_UNVERIFIED  4

struct file_event {
	__u64 timestamp_ns;
	__u64 start_ns;  // process start time (boot clock)
	__u64 exec_id;   // self_exec_id: changes on every execve
	__u32 pid;
	__u32 uid;
	__u32 ppid;
	__s32 dfd;          // tracepoints: directory fd of a relative filename
	__u32 open_flags;   // O_* flags of the open
	__u32 flags;        // FILE_F_*
	__u32 filename_len; // including the NUL
	char  filename[FILE_PATH];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024); // 4 MB
} file_events SEC(".maps");

// Records are built here and copied with bpf_ringbuf_output, not in a ring
// reservation: the hook's path walk calls bpf_loop, and holding a
// reservation across it is not accepted by every verifier this has to load
// on. (Being a map value also puts struct file_event into the object's BTF,
// which the layout test reads.)
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct file_event);
} file_scratch SEC(".maps");

// Events that could not be delivered: ring full, in-flight table full, or
// the filename could not be captured.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} file_lost_events SEC(".maps");

// PIDs that should be excluded from telemetry (Aurora itself).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} self_pids SEC(".maps");

static __always_inline void file_count_lost(void)
{
	__u32 key = 0;
	__u64 *count = bpf_map_lookup_elem(&file_lost_events, &key);
	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline void file_submit(struct file_event *e)
{
	if (bpf_ringbuf_output(&file_events, e, sizeof(*e), 0) != 0)
		file_count_lost();
}

#endif
