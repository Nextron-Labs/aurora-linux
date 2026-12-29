/* SPDX-License-Identifier: GPL-2.0 */
/* aurora_cred.h — could the kernel permit what the current task asks for?
 *
 * For hooks that run before the kernel's own permission checks (syscall
 * tracepoints, security_bpf): without this, any local user could raise tamper
 * alerts with calls the kernel then refuses. */
#ifndef AURORA_CRED_H
#define AURORA_CRED_H

#define AC_CAP(n)		(1ULL << (n))
#define AC_CAP_KILL		AC_CAP(5)
#define AC_CAP_SYS_PTRACE	AC_CAP(19)
#define AC_CAP_SYS_ADMIN	AC_CAP(21)
#define AC_CAP_PERFMON		AC_CAP(38)
#define AC_CAP_BPF		AC_CAP(39)

/* Capabilities bpf(2) asks for before it loads a tracing program or hands out
 * an existing object. */
#define AC_BPF_CAPS		(AC_CAP_SYS_ADMIN | AC_CAP_PERFMON | AC_CAP_BPF)

/* Effective capabilities of the current task; 0 in a user namespace, where
 * they don't count against the host. */
static __always_inline __u64 ac_host_caps(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	const struct cred *cred = BPF_CORE_READ(task, cred);
	__u64 caps = 0;

	if (BPF_CORE_READ(cred, user_ns, level) != 0)
		return 0;
	/* kernel_cap_t is one __u64 since 6.3 and __u32[2], low word first,
	 * before: the same 8 bytes on a little-endian machine. */
	bpf_core_read(&caps, sizeof(caps), &cred->cap_effective);
	return caps;
}

#endif
