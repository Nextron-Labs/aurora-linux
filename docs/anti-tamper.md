# Anti-tamper

`--tamper-protection detect` (default) | `enforce` | `off`

Aurora treats attempts to stop or blind it as events of their own. Tamper alerts go to the normal outputs with `alert_type=tamper`, `tamper_kind`, `tamper_severity` and the actor's pid, executable and command line. Their `level` is the severity on the Sigma scale (`informational` to `critical`).

- [What is detected and blocked](#what-is-detected-and-blocked)
- [Self-test](#self-test)
- [Enforce mode](#enforce-mode)
- [Limits](#limits)

## What is detected and blocked

| Attempt | `detect` | `enforce` |
|---|---|---|
| Any signal to Aurora: `kill`, signals to single threads or process groups, `pidfd_send_signal`, SIGIO via `F_SETOWN` | Alert. Fatal and stopping signals are critical; SIGTERM from the service manager (pid 1 or Aurora's parent) is medium. | Denied, except from pid 1 and Aurora's parent, so `systemctl stop` and `docker stop` still work |
| Debugging or reading its memory: `ptrace`, `process_vm_readv/writev`, `/proc/PID/mem`, `pidfd_getfd` | Alert | Denied |
| Changing its cgroup (`cgroup.kill`, `cgroup.freeze`, `memory.max`, ...), its `oom_score_adj`, or its CPU and I/O priority | Critical alert; medium for the service manager (pid 1 or Aurora's parent), which writes `cgroup.freeze` on every stop and restart | Denied, except from pid 1 and the parent |
| Getting a handle to Aurora's own BPF programs, maps or links (the only way to detach or alter them) | Critical alert | Denied. Other software's BPF objects are not affected. |
| Loading or attaching other tracing eBPF programs (kprobe, tracepoint, fentry, LSM, perf_event, ...) | Alert, plus an inventory scan every 10 seconds | Denied, except for pid 1 |
| Foreign eBPF programs that call `bpf_probe_write_user`, `bpf_override_return` or `bpf_send_signal` | Critical alert | (see the row above) |
| Flooding the kernel so that events are dropped | `event-loss` alert with the number of lost events | Same |
| Killing Aurora anyway (SIGKILL, OOM, crash) | The next start raises `unclean-previous-exit`. For a SIGKILL it names the sender. | Same |

Aurora also hardens itself: it isn't dumpable, sets `oom_score_adj=-900` and ignores signals such as SIGHUP and SIGUSR1. The systemd unit restarts it 3 seconds after every exit, however often it exits: it has no start limit, so killing Aurora again and again doesn't leave it stopped once the kills end.

All of this works when Aurora runs in a container (pid namespace) too.

## Self-test

Every 30 seconds a helper process starts, creates a file, calls `sysinfo` and connects to `127.0.0.1:9`. Each sensor must report its part.

- A sensor that stays silent raises a critical alert. Two misses in a row make Aurora exit, so systemd restarts it with fresh eBPF programs.
- A sensor that is still working through a backlog after 60 seconds raises a `pipeline-lag` alert instead: detections are delayed, not lost.
- Rounds in which the kernel dropped events don't count, so a flood can't force restart loops.
- Aurora recognizes the helper by its pid. No other process can hide its events this way.

Other monitoring tools on the host may see the helper's activity.

## Enforce mode

`enforce` adds BPF-LSM programs that deny the attempts above. It needs:

- a kernel with `CONFIG_BPF_LSM`
- `bpf` in the active LSM list (`cat /sys/kernel/security/lsm`; add `lsm=...,bpf` to the kernel command line)

Without BPF-LSM, Aurora logs a warning and stays in `detect` mode.

**Enforce blocks other tracing eBPF tools** (bpftrace, Falco, Tetragon, perf with BPF, ...) while Aurora runs. Inspecting and managing other software's BPF objects (`bpftool prog show`, `tc`, Cilium, systemd) keeps working. Test it before you roll it out.

## Limits

- A root attacker can still run `systemctl stop aurora`, move Aurora to another cgroup, edit the unit or replace the binary. Aurora alerts where it can see this (a medium alert for the service manager's SIGTERM and cgroup writes, the unclean-exit marker). `RefuseManualStop=yes` in the unit tightens this.
- The kernel's own BPF and LSM can only be fully protected with Secure Boot and kernel lockdown.
- In `detect` mode, a SIGKILL can stop Aurora before its alert is written. The `unclean-previous-exit` alert on the next start covers that.
- After a kill, Aurora sees nothing until systemd has started it again: 3 seconds plus its startup time. Killing it again each time it comes back keeps it down for as long as the attacker keeps that up.
- On kernels without fentry, Aurora falls back to syscall tracepoints and misses signals to single threads and process groups. See [Kernel support](detection.md#kernel-support).
