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
| Network connection | 3 | `inet_sock_set_state` tracepoint (outbound), `security_sock_graft` LSM hook at `accept()` (inbound) | `network_connection` |
| File creation | 11 | `security_file_open` LSM hook (fallback: open syscall tracepoints) | `file_event` |
| BPF program loading | 100 | `bpf()` syscall (tracepoints) | none |
| auditd-style record | 200 | LSM security hooks, syscall entry points | service `auditd` |
| Syslog line | 300 | (optional input, not eBPF) | service `syslog`, `sshd`, `cron`, ... |

### Fields

| Category | Fields |
|---|---|
| `process_creation` | Image, CommandLine, ParentImage, ParentCommandLine, User, LogonId, CurrentDirectory |
| `file_event` | TargetFilename, Image, User |
| `network_connection` | Image, User, SourceIp, SourcePort, DestinationIp, DestinationPort, DestinationHostname, Initiated |
| BPF event | Image, User, BpfCommand, BpfProgramType, BpfProgramId, BpfProgramName |

All of them also carry `ProcessId`, except inbound connections Aurora cannot attribute to a process (see below). Every rule can select `EventID`.

### The process behind an alert

Only `process_creation` events have a command line and a parent for rules to match on. Alerts on all other eBPF events carry them too:

| Field | Content |
|---|---|
| `CommandLine` | The process's command line |
| `ParentImage`, `ParentCommandLine` | Its parent |
| `name`, `file_type` | Only on `mknod` records: the path the call creates, and what it is: `fifo`, `character device` or `block device` |
| `audit_rule` | Only on auditd-style records: the watch or rule that set `key`, in `auditctl` syntax, for example `-w /usr/bin/ssh -p x -k susp_activity` |

- They are added after a rule or IOC has matched, so they can't change what matches.
- A field is left out when Aurora can't confirm that its value belongs to this process, for example after a pid was reused.
- In `cmd > file`, the shell opens the file just before it becomes `cmd`. `Image` and `CommandLine` usually name `cmd`.
- Before kernel 5.17, Aurora sees only the last folders of a deeply nested path. The `name` of a `mknod` record then starts with `...`.
- On kernels without fentry/fexit or without the `security_path_mknod` hook (`CONFIG_SECURITY_PATH`), `file_type` can also be `socket` or `regular file`.
- Watch paths in `audit_rule` may hold wildcards, which `auditctl` doesn't accept.

### Network connections

Aurora reports TCP connections over IPv4 and IPv6 as Sysmon does: Source is the end that opened the connection, Destination the end that accepted it.

| | Initiated | Source | Destination | Image, User, ProcessId |
|---|---|---|---|---|
| Outbound, reported at `connect()` | `true` | local address | remote address | the connecting process |
| Inbound, reported at `accept()` | `false` | remote client | local listener | the accepting process |

- Inbound connections are reported when a process accepts them, so a connection that completes the handshake but is never accepted is not reported. This also works for a server that was already waiting in `accept()` when Aurora started.
- Kernels without fentry/fexit (see [Kernel support](#kernel-support)) report inbound connections when the handshake completes, without Image, User and ProcessId: at that moment the kernel runs in no task of the server, so no process can be attributed.
- Aurora's own connections are not reported, except inbound ones on kernels without fentry/fexit.
- SourcePort of an outbound connection is 0 unless the socket was bound to a port: the kernel picks the port after the point Aurora observes.
- An IPv4 peer of an IPv6 socket (`::ffff:a.b.c.d`) is reported as an IPv4 address.
- Inbound connections to MPTCP sockets (`IPPROTO_MPTCP`, the default for servers built with Go 1.24 or later) are reported with the addresses of their first path. On kernels built without `CONFIG_SECURITY_NETWORK`, Aurora falls back to the `inet_accept` function, which misses them on kernel 6.5 and later, and also misses the first connection to a server that was already waiting in `accept()`.

Aurora captures the command line in the kernel when a process starts, so short-lived processes are reported correctly.

### File creation

Like Sysmon's FileCreate, a file creation event (Event ID 11) is reported when an open creates a file or overwrites an existing one:

| Example | Event |
|---|---|
| `echo x > new-file` | yes, once |
| `echo x > existing-file` (opened for writing with `O_TRUNC`) | yes, once |
| `echo x >> existing-file` (append), other writes to an existing file | no |
| `echo x > /dev/null` (`O_TRUNC` on a device or FIFO) | no |
| `cat existing-file`, any read | no |
| `truncate -s 0 file`, `truncate(2)`, `ftruncate(2)` | no |

An overwrite is reported when the file is opened, just before the kernel truncates it. In rare cases the truncation then fails (for example a security module refuses it); the event is still reported. Opening an existing file with `O_TRUNC` but without write access (`O_RDONLY|O_TRUNC`) is not reported. The event does not say whether the file was created or overwritten. The auditd-style `PATH` records report every write to the watched files (see [How file watches work](#how-file-watches-work)).

Aurora takes these events from the kernel's `security_file_open` hook, which every open passes, whatever the system call: `open` (musl libc on x86-64, so Alpine containers and musl busybox), `openat`, `openat2`, `creat` (glibc on x86-64), 32-bit programs and io_uring. The kernel marks the file when the open created it, and Aurora builds `TargetFilename` in the kernel from the file itself, so it is the absolute path without symlinks, even when the process used a relative name and exited right away. A file created or overwritten in a container is reported once, with the path the container sees, for example `/etc/cron.d/job`. On a FUSE file system that uses passthrough (kernel 6.9 and later), an overwrite may in addition be reported under the path of the underlying file.

Where the kernel cannot attach that hook (see [Kernel support](#kernel-support)), Aurora traces the `open`, `openat`, `creat` and `openat2` system calls instead (arm64 only has `openat` and `openat2`). It reports the same creations and overwrites, but misses 32-bit programs and io_uring, and builds `TargetFilename` from the name the process passed: a relative name is resolved against the process's working directory in `/proc`, which is gone if the process has already exited.

Not reported in either mode: files created without an open, by `mknod` with `S_IFREG`, and `O_TMPFILE` files given a name with `linkat`. Renames and hard links are not creations.

On x86-64 kernels 5.8 to 5.16 the path is built in at most 8 steps. A deeper path keeps its last components and starts with `...`, for example `.../.cache/app/x/y/z/file`, so rules that test the start of the path do not match the rest. A path longer than 511 bytes is shortened the same way on every kernel: it keeps its last whole components and starts with `...`, so rules and IOCs that test the file name still match.

## Sigma rule support

Aurora's Sigma engine is a patched copy of [go-sigma-rule-engine](https://github.com/markuskont/go-sigma-rule-engine). It matches strings case-insensitively, as the Sigma specification requires, and supports `|cased`, `|re|i`, `|re|m`, `|re|s` and `|cidr`. It also loads `|all` keyword maps, integer keywords, `selection_*` keyword lists and rules that contain `---` inside a value, and it treats `not` over fields the event lacks as true, so `selection and not filter` fires when the event has no filter field.

How the rules Aurora ships fare. The packages and `aurora-util update-signatures` install SigmaHQ release r2026-07-01: `rules/linux` plus the Linux rules from `rules-emerging-threats`, 244 rules in all.

| Folder | Rules that load | Notes |
|---|---|---|
| `process_creation` | 122 of 122 | |
| `file_event` | 8 of 8 | |
| `network_connection` | 5 of 5 | 3 of them need DestinationHostname (see [DNS correlation](#dns-correlation)) |
| `auditd` | 53 of 53 | All 53 fire on Aurora's records in the test suite |
| `builtin` | 22 of 22 | 7 are for one log service (`sshd`, `cron`, `vsftpd`, ...) and need the syslog input. The other 15 are keyword rules, which also search the command lines of new processes and the names of created files |
| `emerging-threats` | 34 of 34 | 20 process, 8 file, 1 auditd, 1 keyword and 4 log-service rules (`sshd`, `auth`, `sudo`) |

All 244 rules load. Two of them can never match:

- `lnx_sudo_exploit_cve_2019_14287` (emerging threats) tests a `USER` field that the syslog input does not parse out of sudo log lines, so Aurora excludes it at startup and names the field.
- `lnx_auditd_exploit_cve_2026_31431_af_alg_socket_creation` (emerging threats) needs `SYSCALL` records for `socket()`, which Aurora does not build. It loads but does not fire.

Without the syslog input, Aurora also excludes the 11 log-service rules, so 233 rules are active.

At startup Aurora logs how many rules loaded, failed or were excluded, with one warning for each rule that could not be loaded or can never match, naming its file, title and the reason (for example `missing condition identifier x` or `detection identifier selection is empty`). A rule file that can't be read, such as a dangling symlink, and a subfolder that can't be listed are reported the same way; only a `--rules` folder that can't be read stops the startup. A rule can never match when it needs a field no enabled source emits (for example `Hashes` or `OriginalFileName` in a process rule); the warning names the fields. A field that only appears inside a negated filter never excludes a rule.

Rules for a log source this host doesn't collect, such as the sshd or cron rules without `--syslog-journal` or `--syslog-log`, are not active either. That is expected, so Aurora reports them in one notice that names the services and the flag that collects them; `--verbose` lists each rule. With `--strict-rules`, a rule that could not be loaded or can never match stops the startup; rules for an uncollected log source don't.

To check rules without starting Aurora, for example custom rules before a rollout, use `--dry-run` with the same flags. It reports the same warnings and exits, and it fails if a rule could not be loaded.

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
| `SYSCALL` for `setuid`, `setreuid`, `setresuid` | `security_task_fix_setuid` hook; only when a process's effective uid goes from non-root to 0. `a0`-`a2` are the new uid, euid and saved uid. `key=privilege_escalation` | No SigmaHQ rule yet. Fires on every `sudo` and `su`, since they switch euid |
| `SYSCALL` for `capset` | `security_capset` hook; only when the caller gains one of `CAP_DAC_OVERRIDE`, `CAP_SETGID`, `CAP_SETUID`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`, `CAP_PERFMON`, `CAP_BPF`. `a0` is the gained set. `key=capability_gain` | No SigmaHQ rule yet |
| `SYSCALL` + `PATH` for `mount` | `security_sb_mount` hook. `SYSCALL` has `a3` (mount flags) and `fstype`; `PATH` item 0 is the target, item 1 the device or bind source. `key=mount`. A mount that only changes the flags of something already mounted, a remount or a bind mount of a path onto itself, has the `SYSCALL` record only, so the file-watch rules don't fire on what runc and systemd do to `/proc/sysrq-trigger` | No SigmaHQ rule yet |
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

### Alerts on auditd-style records

A record shows only part of what happened: the key of an exec watch is on the `SYSCALL` record, the arguments are on the `EXECVE` record. Alerts therefore also carry the command line, the parent and the audit rule, see [The process behind an alert](#the-process-behind-an-alert).

### Differences from a real auditd

- No `TTY` / `USER_TTY` records (`pam_tty_audit` keylogging).
- `SERVICE_STOP` and `ADD_USER` come from the command line, not from systemd or shadow-utils.
- The `mount` record comes from the classic `mount(2)` path. Mounts made through the new mount API (`fsopen`, `fsconfig`, `fsmount`, `move_mount`) are not reported.
- The `setuid` record's `uid` and `euid` are the caller's values before the change (a `sudo` shows `uid=0 euid=1`, with `a0`-`a2` = 0), where auditd logs them after the syscall. `a0`-`a2` hold the new values.
- `setfsuid` is not reported. It changes the filesystem uid, not the effective uid that the hook checks.
- A remount has no target in the output, because it gets no `PATH` record (see the `mount` record above).
- The privilege, `mount`, `listen` and `io_uring_setup` records have no tracepoint fallback. They need `fentry`: x86-64 kernels 5.5 and later, arm64 kernels 6.0 and later. On older kernels Aurora runs without them.
- The `setuid` and `capset` records are filtered in the kernel and only report privilege gains, not every call.
- Process exit is not reported: no rule uses it.
- There is no `exit` value. `success=yes` means the kernel's permission checks passed.
- `sysinfo`, `personality`, `memfd_create` and `delete_module` have no security hook. Aurora reads them at the syscall entry points, including 32-bit callers. If the kernel has more than one function with an entry point's name, Aurora can't hook that one and misses its 32-bit callers. On Debian 12's 6.1 kernel this affects `memfd_create`.
- On Docker hosts, "Special File Creation via Mknod Syscall" fires for every FIFO that `dockerd` creates, as it would with auditd.
- In other containers, only writes to exactly-named watched files are seen: no reads, no wildcard paths.
- Some upstream rules are noisy on any host. "Use Of Hidden Paths Or Files" matches every watched hidden file, such as `~/.bashrc`.

## IOC matching

| IOC file | Format | Checked against |
|---|---|---|
| Filename IOCs | `REGEX;SCORE[;FALSE_POSITIVE_REGEX]` | Image, ParentImage, TargetFilename, CommandLine, ParentCommandLine |
| C2 IOCs | One IP or domain per line | The remote end only: DestinationIp and DestinationHostname of outbound connections, SourceIp of inbound connections. Domains therefore match only outbound connections. |

Domain entries match through DestinationHostname, which needs [DNS correlation](#dns-correlation).

IOCs are checked against the Sysmon-style events only, not against auditd-style records or syslog lines.

IOC alerts carry `ioc_type`, `ioc_field`, `ioc_value`, `ioc_score` and `ioc_level`. The score maps to a level, which is also the alert's `level`:

| Score | Level |
|---|---|
| 90+ | critical |
| 75+ | high |
| 60+ | medium |
| 40+ | low |
| below 40 | informational |


## DNS correlation

Network events get a DestinationHostname from the DNS responses Aurora sees. It reads UDP packets from port 53 on every interface of the host's network namespace, loopback included, so it also sees the answers a local stub resolver such as `systemd-resolved` gives to applications. A kernel socket filter passes only those packets. Aurora keeps the name each address last resolved to, the name the client asked for, also when the answer went through a CNAME, for at least 10 minutes and at most 24 hours. DestinationHostname of a connection to that address is that name. This is what lets the domain entries of the C2 IOC file, and Sigma rules on host names, match.

Limits:

- It needs `CAP_NET_RAW` (root has it). Without it Aurora logs a warning at startup and DestinationHostname stays empty. If only the IPv4 or only the IPv6 packet socket can be opened, Aurora logs a warning and reads only the responses sent over that one.
- If reading a packet socket fails, Aurora logs a warning and retries, waiting up to 10 seconds between attempts, until it works again.
- Responses with a name that breaks the DNS limits are ignored: a name longer than 255 bytes on the wire (253 characters), or a compression pointer that does not point back to an earlier name. Parsing such a response costs no more than parsing a normal one.
- DNS over TCP, DNS over TLS and DNS over HTTPS are not seen, nor DNS in containers with their own network namespace.
- An address shared by many names, such as a CDN's, carries the name that resolved to it last.
- The statistics line counts the DNS responses read (`dns_responses`) and the addresses learned (`dns_addresses`).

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

- Lines become the fields `message`, `program`, `pid`, `hostname`, `facility`, `severity` and `raw`. RFC 3164, RFC 5424 and bare lines are supported. In an alert, `message` appears as `event_message`.
- Files are followed from their end and across log rotation.
- A rule for a service only sees lines from that service. For example, the cron rule only sees lines from `cron` or `crontab`, not from other daemons.
- Aurora skips its own log lines, so alerts are never read back in.

## Reading a real auditd log

If you already run auditd, Aurora can read its log instead of building records itself:

```bash
sudo ./aurora --rules /path/to/sigma/rules/linux --audit-mode auditd --audit-log /var/log/audit/audit.log
```

`--audit-mode both` uses both sources, `--audit-mode off` neither. auditd needs the audit rules that each Sigma rule documents. Aurora follows the log across rotation and keeps multi-line records together, so a record is reported about a second after its last line.

auditd writes several records for one event, and only the `SYSCALL` record names the process. Aurora therefore adds that record's fields to the others, so a rule can match on `name` and `exe` together. The exception is `key`, which stays on the `SYSCALL` record as in the log: otherwise a rule on the key would match once per record.

Alerts on these records don't have the [added fields](#the-process-behind-an-alert): the log doesn't say when a process started, so Aurora can't tell a reused pid.

## Kernel support

Aurora picks the best implementation the kernel offers and logs which one is active.

| Kernel | File creation (Event ID 11) | auditd-style file, network and syscall records | Tamper detection |
|---|---|---|---|
| x86-64 5.17+, arm64 6.0+ | Security hook with full path resolution | Security hooks with full path resolution | Security hooks |
| x86-64 5.8 to 5.16 | Security hook; paths deeper than 8 levels start with `...` | Security hooks; paths deeper than 8 levels are only reported when a watch matches | Security hooks |
| No fentry support (e.g. arm64 before 6.0) | Syscall tracepoints (`open`, `openat`, `creat`, `openat2`). 32-bit and io_uring callers are missed; relative names are resolved through `/proc`. | Syscall tracepoints, matched by path string. Respelled paths, symlinks, 32-bit and io_uring callers are missed. | Syscall tracepoints; kills of single threads or process groups are missed |

- Without fentry support, inbound network connections (Event ID 3) carry no process.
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
