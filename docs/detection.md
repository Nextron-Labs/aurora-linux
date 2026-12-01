# Detection

- [Event sources](#event-sources)
- [Sigma rule support](#sigma-rule-support)
- [auditd-style records](#auditd-style-records)
- [IOC matching](#ioc-matching)
- [Syslog and journald](#syslog-and-journald)
- [Reading a real auditd log](#reading-a-real-auditd-log)
- [Kernel support](#kernel-support)

## Event sources

Aurora produces Sysmon-style events, so the SigmaHQ Linux rules match without changes.

| Event | Event ID | Kernel hook | Sigma category |
|---|---|---|---|
| Process creation | 1 | `sched_process_exec` tracepoint | `process_creation` |
| Network connection | 3 | `inet_sock_set_state` tracepoint | `network_connection` |
| File creation | 11 | `openat` with `O_CREAT` (tracepoints) | `file_event` |
| BPF program loading | 100 | `bpf()` syscall (tracepoints) | none |
| auditd-style record | 200 | LSM security hooks, syscall entry points | service `auditd` |
| Syslog line | 300 | (optional input, not eBPF) | service `syslog`, `sshd`, `cron`, ... |

### Fields

| Category | Fields |
|---|---|
| `process_creation` | Image, CommandLine, ParentImage, ParentCommandLine, User, LogonId, CurrentDirectory |
| `file_event` | TargetFilename, Image |
| `network_connection` | Image, DestinationIp, DestinationPort, Initiated (DestinationHostname is always empty) |
| BPF event | Image, User, BpfCommand, BpfProgramType, BpfProgramId, BpfProgramName |

All of them also carry `ProcessId`. Every rule can select `EventID`.

Aurora captures the command line in the kernel when a process starts, so short-lived processes are reported correctly.

## Sigma rule support

Aurora's Sigma engine is a patched copy of [go-sigma-rule-engine](https://github.com/markuskont/go-sigma-rule-engine). It matches strings case-insensitively, as the Sigma specification requires, and supports `|cased` and `|re|i`, `|re|m`, `|re|s`.

How the SigmaHQ Linux rules fare (SigmaHQ, November 2026):

| Folder | Rules that load | Notes |
|---|---|---|
| `process_creation` | 120 of 123 | |
| `file_event` | 8 of 8 | |
| `network_connection` | 4 of 5 | 3 of them need DestinationHostname, so only 1 can match |
| `auditd` | 47 of 53 | All 47 fire on Aurora's records in the test suite |
| `builtin` | 19 of 22 | Need the syslog input |

About 6% of all rules fail to load. The unsupported constructs are `|all` keyword maps, integer keywords, `selection_*` keyword lists and `---` inside a reference URL.

At startup Aurora logs how many rules loaded, failed or were excluded. A rule is excluded when it can never match on this host, for example a syslog rule without `--syslog-log`. With `--strict-rules`, any failed or excluded rule stops the startup.

Rules only see matching events: a `process_creation` rule never sees a file event, and an `sshd` rule only sees sshd log lines.

## auditd-style records

The [SigmaHQ linux/auditd rules](https://github.com/SigmaHQ/sigma/tree/master/rules/linux/auditd) expect raw auditd records. Normally that means installing auditd and writing the audit rules each Sigma rule asks for.

Aurora builds those records itself from eBPF (`--audit-mode ebpf`, the default), with the needed watches built in.

| Record | Built from | Used by rules for |
|---|---|---|
| `EXECVE` | Arguments captured at process start | About 30 command-line rules: `chmod 777`, `xclip`, `steghide`, `iptables`, `tcpdump`, ... |
| `SYSCALL` | Process start; network connect, syslog and module-load hooks; `sysinfo`, `personality`, `memfd_create`, `delete_module` | Web shells (`euid=33`), suspicious executable folders, `insmod`, clearing dmesg, disabling ASLR, port scans |
| `PATH` | File open, create, delete, rename, link, attribute and truncate hooks | Config tampering, `/etc/ld.so.preload`, sysrq, new systemd units, shell profile changes, system discovery |
| `SERVICE_STOP`, `ADD_USER` | Inferred from `systemctl stop`, `ufw disable`, `useradd`, ... | Disabled firewalls, new accounts |
| `SYSCALL` for `setuid`, `setreuid`, `setresuid`, `setfsuid` | `security_task_fix_setuid` hook; only when a process's effective uid goes from non-root to 0. `a0`-`a2` are the new uid, euid and saved uid. `key=privilege_escalation` | No SigmaHQ rule yet. Fires on every `sudo` and `su`, since they switch euid |
| `SYSCALL` for `capset` | `security_capset` hook; only when the caller gains one of `CAP_DAC_OVERRIDE`, `CAP_SETGID`, `CAP_SETUID`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`, `CAP_PERFMON`, `CAP_BPF`. `a0` is the gained set. `key=capability_gain` | No SigmaHQ rule yet |
| `SYSCALL` + `PATH` for `mount` | `security_sb_mount` hook. `SYSCALL` has `a3` (mount flags) and `fstype`; `PATH` item 0 is the target, item 1 the device or bind source. `key=mount` | No SigmaHQ rule yet |
| `SYSCALL` for `listen` | `security_socket_listen` hook, IPv4 and IPv6. `lport` is the local port (0 if not bound yet), `a1` the backlog. `key=network_listen` | No SigmaHQ rule yet |
| `SYSCALL` for `io_uring_setup` | Syscall entry points, 32-bit callers included. `a0` is the ring size | No SigmaHQ rule yet |

### How file watches work

Like auditd's `-w`, a watch is attached to the file, not to its path:

1. Aurora resolves its built-in watch list to the watched files and to the folders where they could be created.
2. eBPF programs on the kernel's security hooks check every file access against that list. The path is only looked up on a hit.
3. Each watch has auditd-style permissions: tamper rules see writes, discovery rules see reads.

Because the kernel has already resolved the file, these tricks don't get around a watch:

- respelled paths (`//etc/ld.so.preload`, `/tmp/../etc/./ld.so.preload`)
- symlinks and hard links
- `/proc/self/fd/N`
- relative paths from a process that exits right away
- changing the path from another thread
- 32-bit syscalls, io_uring and `open_by_handle_at`

Writes to exactly-named watched files (such as `ld.so.preload`) are also matched by name. That covers containers, whose files Aurora doesn't index.

### Differences from a real auditd

- No `TTY` / `USER_TTY` records (`pam_tty_audit` keylogging).
- `SERVICE_STOP` and `ADD_USER` come from the command line, not from systemd or shadow-utils.
- The `mount` record comes from the classic `mount(2)` path. Mounts made through the new mount API (`fsopen`, `fsconfig`, `fsmount`, `move_mount`) are not reported.
- The privilege, `mount`, `listen` and `io_uring_setup` records have no tracepoint fallback. They need `fentry`: x86-64 kernels 5.5 and later, arm64 kernels 6.0 and later. On older kernels Aurora runs without them.
- The `setuid` and `capset` records are filtered in the kernel and only report privilege gains, not every call.
- Process exit is not reported: no rule uses it.
- There is no `exit` value. `success=yes` means the kernel's permission checks passed.
- `sysinfo`, `personality`, `memfd_create` and `delete_module` have no security hook. Aurora reads them at the syscall entry points, including 32-bit callers.
- On Docker hosts, "Special File Creation via Mknod Syscall" fires for every FIFO that `dockerd` creates, as it would with auditd.
- In other containers, only writes to exactly-named watched files are seen: no reads, no wildcard paths.
- Some upstream rules are noisy on any host. "Use Of Hidden Paths Or Files" matches every watched hidden file, such as `~/.bashrc`.

## IOC matching

| IOC file | Format | Checked against |
|---|---|---|
| Filename IOCs | `REGEX;SCORE[;FALSE_POSITIVE_REGEX]` | Image, ParentImage, TargetFilename, CommandLine, ParentCommandLine |
| C2 IOCs | One IP or domain per line | DestinationIp, DestinationHostname |

DestinationHostname is not populated yet, so only IP entries in the C2 file can match.

IOCs are checked against the Sysmon-style events only, not against auditd-style records or syslog lines.

IOC alerts carry `ioc_type`, `ioc_field`, `ioc_value`, `ioc_score` and `ioc_level`. The score maps to a level:

| Score | Level |
|---|---|
| 90+ | critical |
| 75+ | high |
| 60+ | medium |
| 40+ | low |
| below 40 | info |

## Syslog and journald

Off by default. Turn it on to run the SigmaHQ `linux/builtin` rules (sshd, cron, vsftpd, ClamAV, Guacamole, and generic rules for shell history, reverse shells, buffer overflows, ...):

```bash
# Debian/Ubuntu
sudo ./aurora --rules /path/to/sigma/rules/linux --syslog-log /var/log/syslog --syslog-log /var/log/auth.log
# RHEL/Fedora
sudo ./aurora --rules /path/to/sigma/rules/linux --syslog-log /var/log/messages --syslog-log /var/log/secure
# systemd journal
sudo ./aurora --rules /path/to/sigma/rules/linux --syslog-journal
```

- Lines become the fields `message`, `program`, `pid`, `hostname`, `facility`, `severity` and `raw`. RFC 3164, RFC 5424 and bare lines are supported.
- Files are followed from their end and across log rotation.
- A rule for a service only sees lines from that service. For example, the cron rule only sees lines from `cron` or `crontab`, not from other daemons.
- Aurora skips its own log lines, so alerts are never read back in.

## Reading a real auditd log

If you already run auditd, Aurora can read its log instead of building records itself:

```bash
sudo ./aurora --rules /path/to/sigma/rules/linux --audit-mode auditd --audit-log /var/log/audit/audit.log
```

`--audit-mode both` uses both sources, `--audit-mode off` neither. auditd needs the audit rules that each Sigma rule documents. Aurora follows the log across rotation and keeps multi-line records together, so a record is reported about a second after its last line.

## Kernel support

Aurora picks the best implementation the kernel offers and logs which one is active.

| Kernel | File, network and syscall records | Tamper detection |
|---|---|---|
| x86-64 5.17+, arm64 6.0+ | Security hooks with full path resolution | Security hooks |
| x86-64 5.8 to 5.16 | Security hooks; paths deeper than 8 levels are only reported when a watch matches | Security hooks |
| No fentry support (e.g. arm64 before 6.0) | Syscall tracepoints, matched by path string. Respelled paths, symlinks, 32-bit and io_uring callers are missed. | Syscall tracepoints; kills of single threads or process groups are missed |

- Every mode needs BTF (`CONFIG_DEBUG_INFO_BTF=y`, check for `/sys/kernel/btf/vmlinux`). The BPF programs use CO-RE and read the kernel's types from it. Whether a kernel has BTF depends on how the distribution built it, not on the version. Without BTF no eBPF monitor loads and Aurora exits at startup with `kernel too old or BTF disabled ... no BTF found`.
- Kernels before 5.8 are not supported: Aurora needs the BPF ring buffer.
- Tracepoints need tracefs. systemd mounts it at `/sys/kernel/tracing`. Where it's missing, for example in a privileged container, Aurora mounts it at startup. If that fails, Aurora logs a warning, and the monitors that use tracepoints stay off.
- `--tamper-protection enforce` also needs BPF-LSM, see [Anti-tamper](anti-tamper.md#enforce-mode).

Tested kernels:

| Kernel | Result |
|---|---|
| Ubuntu 20.04 with the 5.11, 5.13 and 5.15 HWE kernels | Works |
| Ubuntu 20.04 with the 5.8 HWE and 5.10 OEM kernels | Built without BTF; Aurora exits at startup |
| Ubuntu 22.04 arm64 with the 5.15 kernel (QEMU aarch64 guest) | Works with the syscall-tracepoint fallback (no fentry on this kernel). Events are collected and rules match. |
| arm64 6.12 (Docker Desktop's linuxkit kernel) | Works with the security hooks. Operations whose hook the kernel lacks (it has no `CONFIG_SECURITY_PATH`) keep their syscall tracepoints. Events are collected and rules match. |

Other kernels from 5.8 to 5.16 (among them 5.9, 5.12, 5.14 and 5.16) and arm64 distribution kernels from 6.0 on are not yet tested.
