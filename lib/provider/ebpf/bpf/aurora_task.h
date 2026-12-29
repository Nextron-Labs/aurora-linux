/* SPDX-License-Identifier: GPL-2.0 */
/* aurora_task.h — which process, and which program of it, an event is about.
 *
 * A pid alone doesn't tell: it is reused, and a process can exec another
 * program before userland handles the event. */
#ifndef AURORA_TASK_H
#define AURORA_TASK_H

/* leader_exec_id reads task->self_exec_id at its real width (u32 before 5.9).
 * It grows with every execve; a forked child starts with its parent's. */
static __always_inline __u64 leader_exec_id(struct task_struct *leader)
{
	if (bpf_core_field_size(leader->self_exec_id) == 4) {
		__u32 v = 0;
		BPF_CORE_READ_INTO(&v, leader, self_exec_id);
		return v;
	}
	__u64 v = 0;
	BPF_CORE_READ_INTO(&v, leader, self_exec_id);
	return v;
}

/* Sets start_ns, exec_id and ppid of an event about the current process. */
#define set_process_identity(evt)                                                    \
	do {                                                                         \
		struct task_struct *__task = (struct task_struct *)bpf_get_current_task(); \
		struct task_struct *__leader = BPF_CORE_READ(__task, group_leader);  \
		(evt)->start_ns = BPF_CORE_READ(__leader, start_boottime);           \
		(evt)->exec_id = leader_exec_id(__leader);                           \
		(evt)->ppid = BPF_CORE_READ(__task, real_parent, tgid);              \
	} while (0)

#endif
