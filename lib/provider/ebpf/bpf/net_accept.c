// SPDX-License-Identifier: GPL-2.0
// net_accept.c — optional companion of net_monitor.c: reports accepted
// inbound TCP connections from accept(), in the accepting task's context, so
// they carry the process that owns the connection. net_monitor.c's
// SYN_RECV -> ESTABLISHED transition runs in softirq context, where the
// current task is unrelated to the connection.
//
// Kept separate so net_monitor.c still loads where fexit is unavailable
// (e.g. arm64 before 6.0); inbound connections are then reported by the
// tracepoint without a process. Events go to net_monitor.c's ring buffer
// (map replacement at load time).

//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "aurora_net.h"

// inet_accept() is the proto_ops->accept of TCP over IPv4 and IPv6, called by
// accept(2), accept4(2), io_uring and kernel_accept(). Only the first two
// arguments are declared: the rest of the signature changed in 6.10
// (struct proto_accept_arg), and they are not needed. On success newsock->sk
// is the accepted connection; on failure it stays NULL.
SEC("fexit/inet_accept")
int BPF_PROG(net_inet_accept, struct socket *sock, struct socket *newsock)
{
	struct sock *sk = BPF_CORE_READ(newsock, sk);
	if (!sk)
		return 0;
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	// SCTP also accepts through inet_accept().
	if (BPF_CORE_READ(sk, sk_protocol) != AURORA_IPPROTO_TCP)
		return 0;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	if (net_is_self(pid))
		return 0;

	struct net_event *evt = net_reserve();
	if (!evt)
		return 0;

	evt->timestamp_ns = bpf_ktime_get_ns();
	evt->pid = pid;
	evt->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	evt->family = (__u8)family;
	evt->initiated = 0;
	evt->lport = BPF_CORE_READ(sk, __sk_common.skc_num); // host byte order
	evt->rport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport)); // network byte order

	if (family == AF_INET) {
		net_v4mapped(evt->laddr, BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr));
		net_v4mapped(evt->raddr, BPF_CORE_READ(sk, __sk_common.skc_daddr));
	} else {
		// &array: BPF_CORE_READ_INTO copies sizeof(*dst) bytes.
		BPF_CORE_READ_INTO(&evt->laddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO(&evt->raddr, sk, __sk_common.skc_v6_daddr);
	}

	bpf_ringbuf_submit(evt, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
