# Anti-tamper

`--tamper-protection detect` (default) | `enforce` | `off`

Aurora treats attempts to stop or blind it as events of their own. Tamper alerts go to the normal outputs with `alert_type=tamper`, `tamper_kind`, `tamper_severity` and the actor's pid, executable and command line. Their `level` is the severity on the Sigma scale (`informational` to `critical`).

- [What is detected and blocked](#what-is-detected-and-blocked)
  - [eBPF programs that can do nothing](#ebpf-programs-that-can-do-nothing)
- [Self-test](#self-test)
- [Enforce mode](#enforce-mode)
- [Limits](#limits)

## What is detected and blocked

| Attempt | `detect` | `enforce` |
|---|---|---|
| Any signal to Aurora: `kill`, signals to single threads or process groups, `pidfd_send_signal`, SIGIO via `F_SETOWN` | Alert. Fatal and stopping signals are critical; SIGTERM from the service manager (pid 1 or Aurora's parent) is medium. | Denied, except from pid 1 and Aurora's parent, so `systemctl stop` and `docker stop` still work |
| Debugging or reading its memory: `ptrace`, `process_vm_readv/writev`, `/proc/PID/mem`, `pidfd_getfd` | Alert | Denied |
| Changing its cgroup (`cgroup.kill`, `cgroup.freeze`, `memory.max`, ...), its `oom_score_adj`, or its CPU and I/O priority | Critical alert; medium for the service manager (pid 1 or Aurora's parent), which writes `cgroup.freeze` on every stop and restart | Denied, except from pid 1 and the parent |
| Getting a handle to Aurora's own BPF programs, maps or links (the only way to detach or alter them) | Critical alert. Kernels without fentry support: medium if Aurora [can't tell whose object it is](#limits). | Denied. Other software's BPF objects are not affected. |
| Loading or attaching other tracing eBPF programs (kprobe, tracepoint, fentry, LSM, perf_event, ...) | Alert, except for [programs that can do nothing](#ebpf-programs-that-can-do-nothing), plus an inventory scan every 10 seconds | Denied, except for pid 1 |
| Foreign eBPF programs that call `bpf_probe_write_user`, `bpf_override_return` or `bpf_send_signal` | Critical alert | (see the row above) |
| Flooding the kernel so that events are dropped | `event-loss` alert with the number of lost events | Same |
| Killing Aurora anyway (SIGKILL, OOM, crash) | The next start raises `unclean-previous-exit`. For a SIGKILL it names the sender. | Same |

Attempts that the kernel refuses for lack of permission raise no alert, so unprivileged users can't flood Aurora with them. Critical alerts are never dropped by Aurora's own rate limit. Of the others, it keeps up to 100 at once and 20 per second and [counts the rest](log-format.md#tamper-alerts).

Aurora also hardens itself: it isn't dumpable, sets `oom_score_adj=-900` and ignores signals such as SIGHUP and SIGUSR1. The systemd unit restarts it 3 seconds after every exit, however often it exits: it has no start limit, so killing Aurora again and again doesn't leave it stopped once the kills end.

All of this works when Aurora runs in a container (pid namespace) too.

### eBPF programs that can do nothing

libbpf and other eBPF libraries load tiny programs to find out what the kernel supports. On distributions with systemd 257 and libbpf 1.5, for example Fedora 42, every start of `systemd --user` for root does this, so each first root login would raise an alert.

In `detect` mode, Aurora looks at the program that the kernel has accepted and raises no alert if the program can neither observe nor change anything. All of this must be true:

- It is a kprobe or tracepoint program.
- It uses no maps and writes no memory.
- It has at most 28 instructions and no loop.
- The only kernel functions it calls are `bpf_get_func_ip`, `bpf_get_attach_cookie` and `bpf_probe_read_kernel`. If Aurora can't identify a function, it raises the alert.

Who loads the program and what it is called doesn't matter, because an attacker can choose both. Attaching such a program through a BPF link raises an alert as usual, and the inventory scan reports it if it stays loaded. With `--verbose`, Aurora logs the loads it left out.

## Self-test

Every 30 seconds a helper process starts, calls `sysinfo`, creates and deletes a file and connects to `127.0.0.1:9`. It reports to Aurora which of these actions worked. Each sensor must report the actions that worked.

- A sensor that stays silent although its action worked raises a critical `blind-source` alert. Two misses in a row make Aurora exit, so systemd restarts it with fresh eBPF programs.
- A sensor that is still working through a backlog after 60 seconds raises a `pipeline-lag` alert instead: detections are delayed, not lost.
- Rounds in which the kernel dropped events don't count, so a flood can't force restart loops.
- Aurora recognizes the helper by its pid. No other process can hide its events this way.

The helper creates its file in `/run/aurora-linux` (the systemd unit's `RuntimeDirectory`) or, if that fails, in the temp directory. The file name is random, and an existing file or symlink is never opened.

### Inconclusive rounds

Sometimes the self-test can't check a sensor:

- The helper couldn't do the action: neither directory is writable (read-only root, missing `/tmp` in a minimal container, no free inodes) or loopback is down.
- The helper was killed, for example after 5 seconds on an overloaded host, or couldn't be started at all. Once the helper has started, the exec sensor is still checked: starting the helper is itself an exec.
- Inside a pid namespace, Aurora learns the helper's pid from its first exec event. If that event doesn't arrive within 2 seconds, Aurora doesn't let the helper go on. If the exec sensor has caught up and still reported nothing, the exec sensor counts as silent. The other sensors are inconclusive. Without the exec sensor, the self-test can't run inside a pid namespace.

Inconclusive rounds never raise `blind-source` and never make Aurora exit. They don't end a run of misses either, so killing the helper every other round can't hide a blinded sensor. When a sensor is inconclusive two rounds in a row, Aurora raises a medium `canary-inconclusive` alert with the reason, for example `the canary could not create its probe file: /run/aurora-linux: read-only file system; /tmp: no such file or directory`. The alert repeats at most once an hour per sensor while the problem lasts. Until the cause is fixed, a blinded sensor of that type goes unnoticed.

Other monitoring tools on the host may see the helper's activity.

## Enforce mode

`enforce` adds BPF-LSM programs that deny the attempts above. It needs:

- a kernel with `CONFIG_BPF_LSM`
- `bpf` in the active LSM list (`cat /sys/kernel/security/lsm`; add `lsm=...,bpf` to the kernel command line)

Without BPF-LSM, Aurora logs a warning and stays in `detect` mode.

**Enforce blocks other tracing eBPF tools** (bpftrace, Falco, Tetragon, perf with BPF, ...) while Aurora runs. Inspecting and managing other software's BPF objects (`bpftool prog show`, `tc`, Cilium, systemd) keeps working. Test it before you roll it out.

The decision to block is made before the kernel has checked the program, so the [feature tests of eBPF libraries](#ebpf-programs-that-can-do-nothing) are blocked and reported too. The libraries then treat the feature as missing.

## Limits

- A root attacker can still run `systemctl stop aurora`, move Aurora to another cgroup, edit the unit or replace the binary. Aurora alerts where it can see this (a medium alert for the service manager's SIGTERM and cgroup writes, the unclean-exit marker). `RefuseManualStop=yes` in the unit tightens this.
- The kernel's own BPF and LSM can only be fully protected with Secure Boot and kernel lockdown.
- In `detect` mode, a SIGKILL can stop Aurora before its alert is written. The `unclean-previous-exit` alert on the next start covers that.
- After a kill, Aurora sees nothing until systemd has started it again: 3 seconds plus its startup time. Killing it again each time it comes back keeps it down for as long as the attacker keeps that up.
- A root attacker who makes the self-test inconclusive (by killing the helper or making its directories unwritable) also stops it from detecting a blinded file, network or audit sensor. That shows up as `canary-inconclusive` alerts, not as `blind-source`. The exec sensor is still checked, because starting the helper is itself an exec.
- On kernels without fentry, Aurora falls back to syscall tracepoints and misses signals to single threads and process groups. The tracepoints also can't see whether a call succeeds or what a loaded program does. Aurora then reports every attempt by a process that has the privileges for it, including the feature tests of eBPF libraries. That also goes for handles to other software's eBPF objects: such an alert is critical if the call names one of Aurora's objects by its ID, otherwise medium. See [Kernel support](detection.md#kernel-support).
