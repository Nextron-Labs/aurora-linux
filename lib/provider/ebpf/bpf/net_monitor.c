// SPDX-License-Identifier: GPL-2.0
// net_monitor.c — BPF program for tracepoint/sock/inet_sock_set_state
//
// Traces TCP connection establishment by observing socket state transitions:
//
//   CLOSE -> SYN_SENT        outbound; runs in connect(), in the connecting
//                            task's context, so the current task is the
//                            process that opened the connection.
//   SYN_RECV -> ESTABLISHED  inbound; runs in softirq context when the final
//                            ACK arrives, so the current task is whatever the
//                            CPU happened to be running (often pid 0, an
//                            unrelated process, or the client on loopback).
//                            Reported without a process unless net_accept.c
//                            is attached; then that hook reports the
//                            connection from accept(), in the accepting
//                            task's context, and this path stays silent.

//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "aurora_task.h"
#include "aurora_net.h"

// TCP states relevant for connection detection
#define TCP_CLOSE     7
#define TCP_SYN_SENT  2
#define TCP_SYN_RECV  3
#define TCP_ESTABLISHED 1

// net_config[0] != 0: net_accept.c is attached and reports inbound
// connections. Set by userland after the attach succeeded.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} net_config SEC(".maps");

static __always_inline int inbound_via_accept(void)
{
	__u32 key = 0;
	__u32 *v = bpf_map_lookup_elem(&net_config, &key);
	return v && *v;
}

SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
	int oldstate = BPF_CORE_READ(ctx, oldstate);
	int newstate = BPF_CORE_READ(ctx, newstate);

	__u8 initiated;
	if (oldstate == TCP_CLOSE && newstate == TCP_SYN_SENT) {
		initiated = 1; // outbound connection
	} else if (oldstate == TCP_SYN_RECV && newstate == TCP_ESTABLISHED) {
		if (inbound_via_accept())
			return 0; // reported by net_accept.c
		initiated = 0; // inbound connection established
	} else {
		return 0; // not a connection event
	}

	// DCCP reuses the TCP state numbers.
	if (BPF_CORE_READ(ctx, protocol) != AURORA_IPPROTO_TCP)
		return 0;
	__u16 family = BPF_CORE_READ(ctx, family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	// Only the outbound transition runs in the socket user's context: there
	// the current task is meaningful, for attribution and self-exclusion.
	__u32 pid = 0, uid = 0;
	if (initiated) {
		pid = bpf_get_current_pid_tgid() >> 32;
		if (net_is_self(pid))
			return 0;
		uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	}

	struct net_event *evt = net_reserve();
	if (!evt)
		return 0;

	evt->timestamp_ns = bpf_ktime_get_ns();
	evt->pid = pid;
	evt->uid = uid;
	if (initiated)
		set_process_identity(evt);
	else
		evt->flags = NET_F_NO_PROCESS;
	evt->family = (__u8)family;
	// The tracepoint's s* fields are always the local end, d* the remote end.
	evt->lport = BPF_CORE_READ(ctx, sport);
	evt->rport = BPF_CORE_READ(ctx, dport);
	evt->initiated = initiated;

	if (family == AF_INET) {
		__u32 saddr4 = 0;
		__u32 daddr4 = 0;
		BPF_CORE_READ_INTO(&saddr4, ctx, saddr);
		BPF_CORE_READ_INTO(&daddr4, ctx, daddr);
		net_v4mapped(evt->laddr, saddr4);
		net_v4mapped(evt->raddr, daddr4);
	} else {
		__u8 saddr6[16] = {};
		__u8 daddr6[16] = {};
		// &array: BPF_CORE_READ_INTO copies sizeof(*dst) bytes.
		BPF_CORE_READ_INTO(&saddr6, ctx, saddr_v6);
		BPF_CORE_READ_INTO(&daddr6, ctx, daddr_v6);
		__builtin_memcpy(evt->laddr, saddr6, sizeof(saddr6));
		__builtin_memcpy(evt->raddr, daddr6, sizeof(daddr6));
	}

	bpf_ringbuf_submit(evt, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
