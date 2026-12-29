// SPDX-License-Identifier: GPL-2.0
// aurora_net.h — network event layout and the maps shared by net_monitor.c
// and net_accept.c. Userland loads net_accept.c with net_monitor.c's maps
// (map replacement), so the definitions here MUST stay identical.
//
// struct net_event MUST match bpfNetEvent (listener.go) and decodeNetEvent
// (decode.go).

#ifndef AURORA_NET_H
#define AURORA_NET_H

#include <bpf/bpf_helpers.h>

#define AF_INET  2
#define AF_INET6 10
#define AURORA_IPPROTO_TCP 6
#define AURORA_IPPROTO_MPTCP 262

// net_event.flags
#define NET_F_NO_PROCESS 1 // pid/uid unknown: seen outside the owning task's context

struct net_event {
	__u64 timestamp_ns;
	// The process; all 0 with NET_F_NO_PROCESS.
	__u64 start_ns;  // start time (boot clock)
	__u64 exec_id;   // self_exec_id: changes on every execve
	__u32 pid;       // tgid
	__u32 uid;
	__u32 ppid;
	__u16 lport;     // local port, host byte order
	__u16 rport;     // remote port, host byte order
	__u8  laddr[16]; // local address; IPv4 stored as v4-mapped-v6 (bytes 12-15)
	__u8  raddr[16]; // remote address
	__u8  family;    // AF_INET or AF_INET6
	__u8  initiated; // 1 = outbound (connect), 0 = inbound (accepted)
	__u8  flags;     // NET_F_*
	__u8  _pad[5];
};

// The offsets decodeNetEvent reads and netRecord (net_test.go) writes. The
// struct is not in the objects' BTF (only a ring buffer pointer uses it), so
// they are pinned here instead of being read from it.
_Static_assert(sizeof(struct net_event) == 80, "struct net_event layout changed: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, start_ns) == 8, "net_event.start_ns moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, exec_id) == 16, "net_event.exec_id moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, pid) == 24, "net_event.pid moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, uid) == 28, "net_event.uid moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, ppid) == 32, "net_event.ppid moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, lport) == 36, "net_event.lport moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, rport) == 38, "net_event.rport moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, laddr) == 40, "net_event.laddr moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, raddr) == 56, "net_event.raddr moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, family) == 72, "net_event.family moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, initiated) == 73, "net_event.initiated moved: update decodeNetEvent");
_Static_assert(__builtin_offsetof(struct net_event, flags) == 74, "net_event.flags moved: update decodeNetEvent");

// Ring buffer for network events
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024); // 4 MB
} net_events SEC(".maps");

// Lost event counter
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} net_lost_events SEC(".maps");

// PIDs that should be excluded from telemetry (Aurora itself). Only
// meaningful where the current task is the socket's user.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} self_pids SEC(".maps");

static __always_inline int net_is_self(__u32 tgid)
{
	return bpf_map_lookup_elem(&self_pids, &tgid) != NULL;
}

// net_reserve reserves a zeroed-header event or counts it as lost.
static __always_inline struct net_event *net_reserve(void)
{
	struct net_event *evt = bpf_ringbuf_reserve(&net_events, sizeof(*evt), 0);
	if (!evt) {
		__u32 key = 0;
		__u64 *count = bpf_map_lookup_elem(&net_lost_events, &key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return NULL;
	}
	evt->start_ns = 0;
	evt->exec_id = 0;
	evt->pid = 0;
	evt->uid = 0;
	evt->ppid = 0;
	evt->flags = 0;
	__builtin_memset(evt->_pad, 0, sizeof(evt->_pad));
	return evt;
}

// net_v4mapped stores an IPv4 address (network byte order) as ::ffff:a.b.c.d.
static __always_inline void net_v4mapped(__u8 *dst, __u32 addr)
{
	__builtin_memset(dst, 0, 10);
	dst[10] = 0xff;
	dst[11] = 0xff;
	__builtin_memcpy(&dst[12], &addr, sizeof(addr));
}

#endif // AURORA_NET_H
