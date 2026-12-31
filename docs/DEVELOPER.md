# Aurora Linux -- Developer Guide

This document is written for an LLM or developer picking up this codebase.
It explains what Aurora Linux is, how the code is organized, what design
decisions were made (and why), how it is tested, and what remains to be
done. Read this before touching any source file. User-facing behavior (flags,
event types, deployment) is documented in the [README](../README.md) and the
user docs next to this file: [installation](installation.md),
[configuration](configuration.md), [detection](detection.md) and
[anti-tamper](anti-tamper.md).

---

## 1. What Is Aurora Linux?

Aurora Linux is a standalone, open-source Linux telemetry and detection
agent. It:

1. Collects system telemetry in real time via **eBPF** (tracepoints, and
   fentry programs on the kernel's LSM security hooks).
2. Normalizes each event into a flat key-value schema that Sigma rules
   understand: Sysmon-style fields (`Image`, `CommandLine`, ...) and
   auditd-style records (`type`, `SYSCALL`, `exe`, `a0`, ...).
3. Evaluates events against **Sigma rules** and IOC lists and emits alerts on
   match.
4. Protects itself against being stopped or blinded (anti-tamper).

Optional inputs are syslog files / journald and a real auditd log.

It is inspired by the Windows-based Aurora agent (which uses ETW + Sigma) but
shares **zero code** with it. This is an entirely separate Go codebase.

### Target environment

- Linux kernel 5.8+ with BTF (`/sys/kernel/btf/vmlinux`). See [Kernel support](detection.md#kernel-support)
  for what changes between 5.8 and 5.17+.
- Runs as root (or with CAP_BPF + CAP_PERFMON + CAP_SYS_PTRACE, plus CAP_NET_RAW for DNS correlation).
- Deployed as a systemd service (`deploy/aurora.service`).

---

## 2. Repository Layout

```
aurora-linux/
├── cmd/aurora/                  CLI entry point
│   ├── main.go                  Cobra root command, flag definitions, config overrides
│   └── agent/
│       ├── agent.go             Agent lifecycle: init → collect → shutdown
│       ├── parameters.go        Configuration struct, defaults, DefaultVersion
│       ├── config.go            YAML config file (--config)
│       ├── validate.go          Startup parameter validation (user-facing errors)
│       ├── output_format.go     syslog/json format resolution
│       ├── logfile_sink.go      log file sink: a write error doesn't reach the other outputs
│       ├── output_sinks.go      queued, non-blocking TCP and UDP sinks
│       ├── profiling.go         Profiling socket and endpoint, figures for collect-profile
│       ├── resources.go         CPU and memory of Aurora's own process
│       └── tamper.go            Anti-tamper: alerts, canary loop, event-loss checks
├── cmd/aurora-util/             update-signatures, upgrade-aurora, collect-profile
├── lib/
│   ├── provider/
│   │   ├── provider.go          EventProvider + Event interfaces
│   │   ├── ebpf/                eBPF provider (the main telemetry source)
│   │   │   ├── bpf/             BPF C programs (compiled with bpf2go, see generate.go)
│   │   │   │   ├── exec_monitor.c, exec_exe.c      process creation (+ argv, exe path)
│   │   │   │   ├── file_hooks.c, file_monitor.c    file creation (security_file_open; fallback: open syscall tracepoints)
│   │   │   │   ├── net_monitor.c                   TCP state changes
│   │   │   │   ├── bpf_monitor.c                   bpf() syscall
│   │   │   │   ├── audit_hooks.c, syscall_hooks.c  auditd records from LSM hooks / syscall entries
│   │   │   │   ├── audit_monitor.c                 auditd records from syscall tracepoints (fallback)
│   │   │   │   ├── tamper_hooks.c, tamper_monitor.c, tamper_lsm.c, whoami.c   anti-tamper
│   │   │   │   ├── aurora_task.h                   start time, exec ID and parent of an event's process
│   │   │   │   └── include/                        vendored libbpf headers
│   │   │   ├── generate.go      //go:generate directives for bpf2go
│   │   │   ├── bpf_stubs.go     Non-Linux stubs (build tag: !linux)
│   │   │   ├── listener.go      Listener: load, attach, read ring buffers (Sysmon-style events)
│   │   │   ├── listener_audit.go  Security-hook and audit-tracepoint loading, hook coverage
│   │   │   ├── listener_file.go   File-creation monitor loading (hook or tracepoint fallback)
│   │   │   ├── audit*.go        auditd record synthesis and the built-in watch list
│   │   │   ├── tamper*.go       anti-tamper sensors, canary, BPF inventory scan
│   │   │   ├── fieldmap.go      Builds DataFieldsMap for each Sysmon-style event type
│   │   │   ├── identity.go      exe/auid cache validated against process start time
│   │   │   ├── procfs.go        /proc/PID/* helpers
│   │   │   └── usercache.go     UID→username LRU cache
│   │   ├── audit/               auditd log provider (--audit-mode auditd/both)
│   │   ├── syslog/              syslog file + journald provider (--syslog-log/--syslog-journal)
│   │   └── replay/              JSONL replay provider (tests without BPF)
│   ├── dnscache/                DNS responses → IP→hostname cache for DestinationHostname
│   ├── distributor/             Event routing + enrichment dispatch (+ replay pipeline tests)
│   ├── enrichment/              DataFieldsMap, EventEnricher, LRU process correlator
│   ├── sizedlru/                LRU cache bounded by entries and memory (correlator, identity cache)
│   ├── consumer/
│   │   ├── sigma/               Sigma rule loading, logsource routing, matching, throttling, match evidence
│   │   └── ioc/                 Filename and C2 IOC matching
│   ├── profiling/               What the profiling endpoint reports (shared with aurora-util)
│   └── logging/                 JSON, syslog and text formatters
├── third_party/go-sigma-rule-engine/   Patched copy of the Sigma engine (Apache-2.0)
├── resources/
│   ├── iocs/                    Bundled filename and C2 IOC files
│   └── log-sources/             Early category→source mapping files (not used by the code)
├── deploy/
│   ├── aurora.service           systemd unit file
│   ├── aurora.env               default runtime env vars
│   ├── aurora.logrotate         log rotation, installed to /etc/logrotate.d
│   └── templates/               example env/rsyslog/cron templates
├── scripts/
│   ├── build-package.sh         release package assembly
│   ├── install-service.sh       cross-distro service install script
│   └── install-maintenance-cron.sh  cron maintenance installer
├── skills/aurora-instance-ops/  Agent skill for installing and operating Aurora
├── docs/
│   ├── DEVELOPER.md             This file
│   └── releases/                Release notes, one file per tag
├── .github/workflows/           package-ci.yml (lint, test, package), package-release.yml
├── Makefile
├── go.mod
└── go.sum
```

---

## 3. Data Flow (Event Pipeline)

```
KERNEL SPACE                                 USER SPACE

┌─────────────────────────────┐
│ tracepoints: sched_process_ │──┐
│ exec, inet_sock_set_state,  │  │
│ bpf (fallback: open*)       │  │  ┌──────────┐   ┌─────────────┐   ┌─────────────┐
├─────────────────────────────┤  ├─▶│ Listener │──▶│ Distributor │──▶│ Sigma + IOC │──▶ alerts (stdout,
│ fentry: LSM security hooks, │  │  │ (ring    │   │ (enrich +   │   │ consumers   │    file, TCP/UDP)
│ per-ABI syscall entries     │──┘  │ buffers) │   │  correlate) │   │             │
│ (fallback: sys_enter_*)     │     └──────────┘   └─────────────┘   └─────────────┘
└─────────────────────────────┘                          ▲
                                 syslog files, journald, ┘
                                 auditd log (optional)
```

The anti-tamper sensors use their own ring buffer; their alerts are logged by
`cmd/aurora/agent/tamper.go` and do not pass through the consumers.

### Step by step:

1. **BPF program** fires on a kernel hook, populates a small struct
   (~64-300 bytes), submits it to a BPF ring buffer.
2. **Listener** (`listener.go`, `listener_audit.go`) has a goroutine per ring
   buffer. It parses the raw bytes into a Go struct (`bpfExecEvent`,
   `bpfFileEvent`, `bpfNetEvent`, `bpfBpfEvent`, `bpfHookEvent`,
   `bpfAuditEvent`), then **reconstructs** rich fields from `/proc/PID/*`
   (exe, cmdline, cwd, loginuid) and the UID→username cache. Exec events also
   carry argv and the exe path captured in-kernel, so short-lived processes do
   not depend on `/proc`.
3. The listener builds a `DataFieldsMap` with Sigma-compatible field names
   (e.g., `"Image"`, `"CommandLine"`, `"TargetFilename"`, `"DestinationIp"`,
   or raw auditd fields for audit records) and wraps it in an `ebpfEvent`
   implementing `provider.Event`.
4. The agent drops events matching `--process-exclude` and canary events, then
   hands the rest to the **Distributor**, which applies registered
   **enrichment functions** (parent process fields and the image of
   file/network events from the LRU correlator) and forwards the event to
   all consumers.
5. **SigmaConsumer** routes the event to the rules whose logsource fits
   (category from the Event ID, service from `Services()`), wraps it in a
   `sigmaEventWrapper` (which implements `Select(key)` and `Keywords()`),
   skips the rules whose required literals the event lacks (literal
   prefilter, below) and evaluates the rest. On match, it logs the alert with
   match evidence.
   **IOC consumer** checks the same event against the IOC lists.

---

## 4. Key Interfaces

### provider.Event (lib/provider/provider.go)

```go
type Event interface {
    ID() EventIdentifier       // {ProviderName: "LinuxEBPF", EventID: 1|3|11|100|200}, see section 5
    Process() uint32           // PID
    Source() string            // "LinuxEBPF:ProcessExec" etc.
    Time() time.Time
    enrichment.DataFields      // Value(key) + ForEach(fn)
}
```

Every event in the pipeline implements this. The `enrichment.DataFields`
embedding gives access to `Value("Image")`, `Value("CommandLine")`, etc.
Events may also implement `sigma.ServiceProvider` (`Services() []string`, used
for logsource routing) and `sigma.KeywordProvider` (narrows keyword matching,
e.g. to a syslog line's message). eBPF events offer one text each: a process's
`CommandLine` (not `ParentCommandLine`), a created file's `TargetFilename`,
nothing for network and BPF events, and an auditd-style record's own fields
(EXECVE and PATH records leave out the SYSCALL fields they carry for context,
`syscallContextFields`). Rules with neither logsource service nor category
skip auditd-style records, whose EXECVE repeats the process event's command
line.

### provider.EventProvider (lib/provider/provider.go)

```go
type EventProvider interface {
    Name() string
    Description() string
    Initialize() error
    Close() error
    AddSource(source string) error
    SendEvents(callback func(event Event))  // blocks until Close()
    LostEvents() uint64
}
```

Providers:
- `ebpf.Listener` -- real eBPF telemetry (Linux only)
- `audit.AuditProvider` -- auditd log files (`--audit-mode auditd` or `both`)
- `syslog.Provider` -- syslog files and journald (optional)
- `replay.ReplayProvider` -- reads JSONL files (any OS, for testing)

### distributor.EventConsumer (lib/distributor/distributor.go)

```go
type EventConsumer interface {
    Name() string
    Initialize() error
    HandleEvent(event provider.Event) error
    Close() error
}
```

Consumers: `sigma.SigmaConsumer` and `ioc.Consumer`.

### enrichment.DataFieldsMap (lib/enrichment/enricher.go)

The central key-value store per event. It is `map[string]fmt.Stringer`.
Methods: `Value(key)`, `ForEach(fn)`, `AddField(key, value)`, `RenameField(old, new)`.

---

## 5. Event Types and Field Mappings

| Event ID | Provider / source string | Origin | Sigma logsource it serves |
|---|---|---|---|
| 1 | `LinuxEBPF:ProcessExec` | `tracepoint/sched/sched_process_exec` | category `process_creation` |
| 3 | `LinuxEBPF:NetConnect` | `tracepoint/sock/inet_sock_set_state`, `fentry/security_sock_graft` (fallback `fexit/inet_accept`) | category `network_connection` |
| 11 | `LinuxEBPF:FileCreate` | `fentry/security_file_open`; fallback `tracepoint/syscalls/sys_{enter,exit}_{openat,open,creat,openat2}` | category `file_event` |
| 100 | `LinuxEBPF:BpfEvent` | `tracepoint/syscalls/sys_{enter,exit}_bpf` | none (only rules without a category see it) |
| 200 | `LinuxEBPF:Audit` | LSM security hooks, per-ABI syscall entries, exec, syscall tracepoints (fallback) | service `auditd` |
| 0 | `LinuxAudit:Auditd` | auditd log file (`lib/provider/audit`) | service `auditd` |
| 300 | `LinuxSyslog:Syslog` | syslog files, journald (`lib/provider/syslog`) | service `syslog` plus per-program services (`sshd`, `cron`, `auth`, ...) |

There is no Event ID 2 (file creation time change): `utimensat` on watched
files is reported as an auditd-style `PATH` record instead.

Category routing lives in `eventCategory()` (`lib/consumer/sigma/sigmaconsumer.go`);
service routing uses `Services()`. Rules whose product is not `linux`, or whose
service Aurora does not collect, are excluded at startup (`rule_coverage.go`).
The details of Event IDs 200, 0 and 300 are in [detection.md](detection.md)
("auditd-style records", "Syslog and journald", "Reading a real auditd log").

### Event ID 1: process_creation

**BPF hook**: `tracepoint/sched/sched_process_exec` (`exec_monitor.c`, plus `exec_exe.c` for the exe path)
**Ring buffer**: `events` (8 MB)

| Sigma Field          | Source                                        | DataFieldsMap Key      |
|----------------------|-----------------------------------------------|------------------------|
| `Image`              | exe path from `exec_exe.c`; fallback `/proc/PID/exe`, then BPF `filename` | `"Image"` |
| `CommandLine`        | argv captured in-kernel (first 4 KiB); fallback `/proc/PID/cmdline` (NUL→space) | `"CommandLine"` |
| `ParentImage`        | Correlator cache → `/proc/PPID/exe` (`parentOf`) | `"ParentImage"`        |
| `ParentCommandLine`  | Correlator cache → `/proc/PPID/cmdline` (`parentOf`) | `"ParentCommandLine"`  |
| `User`               | BPF uid → `os/user.LookupId()`                | `"User"`               |
| `LogonId`            | `/proc/PID/loginuid`                          | `"LogonId"`            |
| `CurrentDirectory`   | `/proc/PID/cwd`                               | `"CurrentDirectory"`   |

Internal: `ProcessId`, `ParentProcessId`, `CommandLineTruncated`.

### Event ID 11: file_event

**BPF hooks**: `fentry/security_file_open` (`file_hooks.c`, built default and
`-DAURORA_LEGACY` like `audit_hooks.c`); fallback
`tracepoint/syscalls/sys_{enter,exit}_{openat,open,creat,openat2}` (`file_monitor.c`)
**Ring buffer**: `file_events` (4 MB); record layout in `bpf/file_event.h`

| Sigma Field       | Source                                            | DataFieldsMap Key   |
|--------------------|--------------------------------------------------|---------------------|
| `TargetFilename`   | Hook: path built in-kernel from `file->f_path` (`aurora_path.h`). Tracepoints: user filename + dfd, resolved via `/proc` | `"TargetFilename"`  |
| `Image`            | `programOf` (see "Which program an event is about") | `"Image"`           |

Internal: `User`, `ProcessId`, `FileFlags` (the open's `O_*` flags).

**Filtering** (Sysmon FileCreate semantics): opens that created the file
(`FMODE_CREATED` in `file->f_mode`) or overwrote an existing regular file
(`FMODE_WRITE`, `O_TRUNC` in `f_flags`, `S_IFREG` inode). Appends, other
write opens, `O_RDONLY|O_TRUNC`, `truncate(2)`/`ftruncate(2)` and
`> /dev/null` are not events. The hook runs on every open on the host:
`f_mode & (FMODE_CREATED|FMODE_WRITE)` sends read-only opens away after one
load; write opens of existing files need `O_TRUNC` (second load) and a
regular inode before the self check and path walk. `O_TRUNC` is still in
`f_flags` at `security_file_open` (`do_dentry_open` clears it after
`->open()`), and the truncation happens later in `do_open`, so an overwrite
is reported even if the truncation then fails. The tracepoints remember name
pointer, flags and dfd at entry for `O_CREAT`, or `O_TRUNC` with write
access (flag tests before the `self_pids` lookup) and, on success, look the
returned fd up in the task's file table for the same conditions before
reading the name; if the table cannot be read the event is sent with
`FILE_F_UNVERIFIED`.
`listener_file.go` loads the hook through `loadHookCollection` (default,
then legacy build; target pruned if the kernel lacks `security_file_open`)
and falls back to the tracepoints if it does not load or attach. Tracepoints
are attached per syscall, exit before enter; missing ones (`open`, `creat` on
arm64) are skipped. Ring full, in-flight table full and unreadable names
count in `file_lost_events`. A partial legacy path (`FILE_F_PARTIAL`) is
reported as `...` + the walked components.

### Event ID 3: network_connection

**BPF hooks**: `tracepoint/sock/inet_sock_set_state` (`net_monitor.c`), `fentry/security_sock_graft` or, without it, `fexit/inet_accept` (`net_accept.c`, optional)
**Ring buffer**: `net_events` (4 MB, shared by both objects through map replacement)

| Sigma Field          | Source                                     | DataFieldsMap Key       |
|----------------------|--------------------------------------------|-------------------------|
| `Image`              | `programOf`, as for file events            | `"Image"`               |
| `DestinationIp`      | BPF `raddr` (outbound) / `laddr` (inbound) | `"DestinationIp"`       |
| `DestinationPort`    | BPF `rport` (outbound) / `lport` (inbound) | `"DestinationPort"`     |
| `Initiated`          | which hook reported the connection         | `"Initiated"`           |
| `DestinationHostname`| `lib/dnscache` (DNS responses seen)        | `"DestinationHostname"` |

Internal: `SourceIp`, `SourcePort`, `User`, `ProcessId`, `Protocol`.

**Direction and attribution**: the BPF record carries the local (`l*`) and
remote (`r*`) end; `netConnFromRaw` maps them to Source/Destination as Sysmon
does (Source = initiator). `TCP_CLOSE→TCP_SYN_SENT` on the tracepoint is
outbound (`Initiated: "true"`) and runs in `connect()`, so the current task is
the connecting process. Inbound (`Initiated: "false"`) comes from
`fentry/security_sock_graft`, which `sock_graft()` calls when `accept()`
hands the new connection to its caller, in the accepting task; only calls
with `parent->sk == sk` count. It covers `inet_accept` (TCP) and
`mptcp_stream_accept` (MPTCP; it calls `__inet_accept` directly since 6.5),
and, unlike an fexit on the accept function, a thread that was already
blocked in `accept()` when the program was attached. Kernels without
`security_sock_graft` (`CONFIG_SECURITY_NETWORK` off) get `fexit/inet_accept`
instead. The tracepoint's
`TCP_SYN_RECV→TCP_ESTABLISHED` runs in softirq context, where the current
task is unrelated; it only reports inbound connections when `net_accept.c`
could not attach (`net_config` stays 0), with `NET_F_NO_PROCESS` set, and the
event then has no `Image`, `User` or `ProcessId`. The self-exclusion map is
only consulted where the current task is meaningful.

### Event ID 100: bpf_event

**BPF hooks**: `tracepoint/syscalls/sys_enter_bpf` + `sys_exit_bpf` (`bpf_monitor.c`)

Fields: `Image`, `User`, `ProcessId`, `BpfCommand`, `BpfProgramType`,
`BpfProgramId` (the syscall's return value), `BpfProgramName`.

---

## 6. Dependencies

| Package | Import Path | Purpose |
|---------|------------|---------|
| cilium/ebpf v0.22 | `github.com/cilium/ebpf` | Pure-Go eBPF: load BPF programs, ring buffer, maps. No CGO. |
| go-sigma-rule-engine v0.3 | `third_party/go-sigma-rule-engine` | Sigma rule parsing and evaluation. Vendored copy of `github.com/markuskont/go-sigma-rule-engine` with Aurora patches (case-insensitive matching, rule-loading fixes, `not` semantics). Apache-2.0. |
| logrus v1.9 | `github.com/sirupsen/logrus` | Structured logging. |
| cobra v1.10 | `github.com/spf13/cobra` | CLI framework. |
| golang-lru/v2 v2.0 | `github.com/hashicorp/golang-lru/v2` | LRU caches (user cache; `lib/sizedlru` builds on its `simplelru`). |
| golang.org/x/time | `golang.org/x/time/rate` | Per-rule Sigma match throttling. |
| yaml.v2 | `gopkg.in/yaml.v2` | `--config` file and Sigma rule parsing. |
| gobwas/glob | `github.com/gobwas/glob` | Wildcard matching in the Sigma engine. |

### Important: Sigma library choice

Aurora needs an open-source Sigma engine, so it uses a patched copy of
`github.com/markuskont/go-sigma-rule-engine` in `third_party/` (see
section 9). Its event interface requires two methods:

```go
Select(key string) (interface{}, bool)   // key-value field lookup
Keywords() ([]string, bool)              // unstructured keyword matching
```

These are implemented by `sigmaEventWrapper` in `sigmaconsumer.go`.

---

## 7. Build Instructions

### On macOS (development)

The project compiles on macOS using stub types (`bpf_stubs.go`, build tag
`!linux`). BPF programs won't load, but all Go code compiles and non-BPF
tests run:

```bash
go build ./...
go test ./...
go vet ./...
```

### On Linux (production)

```bash
# Prerequisites: clang, bpftool (for vmlinux.h); libbpf headers are vendored in lib/provider/ebpf/bpf/include
make bpf-generate   # writes lib/provider/ebpf/bpf/headers/vmlinux.h, then runs go generate

# Or by hand:
mkdir -p lib/provider/ebpf/bpf/headers
bpftool btf dump file /sys/kernel/btf/vmlinux format c > lib/provider/ebpf/bpf/headers/vmlinux.h
go generate ./lib/provider/ebpf/

# Build the binaries (make build also runs bpf-generate when bindings are missing):
make build
# or: go build -o aurora ./cmd/aurora/ && go build -o aurora-util ./cmd/aurora-util/

# Run (requires root or appropriate capabilities):
sudo ./aurora --rules /path/to/sigma/rules/linux/ --json
```

The `go generate` step produces `*_bpfel.go` and `*_bpfel.o` files
(`syscall_hooks.c` once per architecture). They are **not committed** (see
`.gitignore`); every Linux build, including CI, generates them first. The
comment in `generate.go` that says otherwise is outdated.

### CLI flags

The flags are documented in [configuration.md](configuration.md) and defined in
`cmd/aurora/main.go`. When adding a flag, also add it to `applyCLIOverrides`
(`main.go`), to `yamlConfig` (`agent/config.go`) and to `configuration.md`.

Startup validation (`agent/validate.go`) fails fast with actionable errors when:
- `--rules` is missing, empty, or contains non-directory paths.
- numeric flags are out of range (e.g., non-power-of-two `--ringbuf-size`,
  `--correlation-cache` <= 0, negative `--throttle-rate` or `--stats-interval`).
- `--min-level`, `--audit-mode` or `--tamper-protection` has an unknown value.
- `--logfile` points to a path whose parent directory does not exist, or a
  `--syslog-log` path is Aurora's own log file.
- format flags are not `syslog` or `json`.
- `--tcp-target` / `--udp-target` are not valid `host:port`, or
  `--pprof-listen` is not a loopback `host:port`.
- `--pprof-socket` is neither an absolute path nor `off`.
- `--no-stdout` is set without a log file, TCP or UDP sink.
- an explicitly set `--filename-iocs` / `--c2-iocs` file cannot be read.

### Releasing

1. Set the new version in `DefaultVersion` (`cmd/aurora/agent/parameters.go`)
   and `VERSION` (`Makefile`).
2. Write the release notes to `docs/releases/vX.Y.Z.md` (Markdown, no title:
   the release name is set by the workflow).
3. Push the tag `vX.Y.Z`. `package-release.yml` builds the packages and
   publishes the release with the notes file above GitHub's generated list of
   merged PRs. Without a notes file only the generated list is used.

---

## 8. Testing

### CI (`.github/workflows/package-ci.yml`)

Runs on every push and pull request:

- **Lint**: generates the eBPF bindings, then golangci-lint v2.5.0.
- **Test**: generates the eBPF bindings, then `go test -race -count=1 ./...`
  on ubuntu-22.04 and ubuntu-24.04, each on x86-64 and arm64 runners. The tests
  run unprivileged: they do not load BPF programs into the kernel.
- **Package**: builds the release tarballs for amd64, 386 and arm64 with a
  fresh SigmaHQ checkout.

### What the unit tests cover

Every package has tests. Notable ones:

| Test file | What it covers |
|-----------|---------------|
| `lib/distributor/integration_test.go` | Replay → distributor → Sigma and IOC consumers end to end, parent enrichment, no false positives on clean events, panic recovery |
| `lib/provider/ebpf/audit_rules_test.go` | Synthetic activity through the real SigmaHQ `linux/auditd` rules; every loadable rule must fire (see below) |
| `lib/provider/ebpf/audit_hooks_test.go`, `listener_audit_test.go` | Security-hook record decoding, watch expansion, mountinfo parsing, per-hook fallback selection |
| `lib/provider/ebpf/tamper_test.go`, `tamper_prog_test.go`, `canary_backlog_test.go` | Tamper alert classification and dedup, programs that need no alert, BPF helper inventory, canary and pipeline-lag logic, unclean-exit detection |
| `lib/provider/ebpf/listener_file_test.go`, `listener_file_linux_test.go` | File event decoding against the compiled objects' BTF, path selection, loader/program names |
| `lib/provider/ebpf/fieldmap_test.go`, `event_test.go`, `procfs_test.go`, `usercache_test.go` | Field mapping, /proc helpers, user cache |
| `lib/consumer/sigma/*_test.go` | Rule loading and exclusion, case-insensitive matching, match evidence, throttling, redaction; `prefilter_test.go`: same results with and without the literal prefilter on generated and SigmaHQ rules; `longfield_bench_test.go`: per-event cost with long command lines |
| `lib/consumer/ioc/*_test.go` | IOC parsing, filename index, matching, bundled IOC files |
| `lib/provider/audit/*_test.go`, `lib/provider/syslog/syslog_test.go` | auditd log parsing and tailing (rotation, truncation), syslog parsing and service mapping |
| `cmd/aurora/...`, `cmd/aurora-util/...` | Flag/config handling, validation, output sinks, update helpers |
| `third_party/go-sigma-rule-engine/*_test.go` | Upstream engine tests plus `modifiers_test.go`, `load_test.go`, `not_test.go`, `skipped_test.go`, `possible_test.go`, `fast_matchers_test.go` and `prefilter_test.go` for the patches |

### Tests that need extra setup

- `TestAuditRecordsTriggerSigmaAuditdRules` needs the SigmaHQ
  `rules/linux/auditd` folder: `AURORA_SIGMA_AUDITD_RULES=/path/to/sigma/rules/linux/auditd`
  (default `~/sigma/rules/linux/auditd`). It skips otherwise, so it **does
  not run in CI**. Rules that the engine cannot evaluate would be listed in
  `upstreamEngineGaps` and only logged; it is empty now. Extend the scenarios
  when new rules appear upstream.
- `AURORA_BENCH_RULES` points the auditd benchmark in the same file at a rule
  folder.
- `TestPrefilterGivesSameResultsOnSigmaHQRules` and
  `BenchmarkHandleEventLongFields` (`lib/consumer/sigma`) use the SigmaHQ
  `rules/linux` folder, plus `rules-emerging-threats` if it sits next to it:
  `AURORA_BENCH_RULES`, else the parent of `AURORA_SIGMA_AUDITD_RULES` (so the
  test runs in CI), else `~/sigma/rules/linux`. They skip if it is absent.
  `go test ./lib/consumer/sigma -run '^$' -bench HandleEventLongFields`
  compares the cost per exec event with and without the literal prefilter.
- `TestLiveFileCreate` loads the file-creation hook (default and legacy
  build) and the tracepoint fallback, checks which opens give an event
  (`> new`, `> existing` once; `>>`, `> /dev/null`, reads, plain writes,
  `O_RDONLY|O_TRUNC`, `truncate(2)` none) and creates files through
  `openat`, `openat2`, `open`/`creat` (x86-64), a dfd, io_uring and a
  short-lived child; `TestLiveFileCreateNamesTheProcess` checks that the
  events of hundreds of processes that exit at once name their program,
  command line and parent; `TestLiveFileCreateOverhead` logs the cost per open:
  `AURORA_LIVE_FILE_TEST=1 go test ./lib/provider/ebpf -run TestLiveFileCreate -v`
  as root.
- `TestLiveTamper` loads the real BPF programs:
  `AURORA_LIVE_TAMPER_TEST=1 go test ./lib/provider/ebpf -run TestLiveTamper -v`
  as root (see "Anti-tamper" in section 9). `TestLiveTamperBPFActors` checks
  which `bpf(2)` calls by other processes, privileged or not, raise an alert,
  on the hooks and on the tracepoint fallback; it needs no BPF-LSM.

There is no automated test that loads the eBPF programs and checks real kernel
events end to end; that is done by hand on test hosts (see section 10).

---

## 9. Design Decisions and Rationale

### Why eBPF and not auditd/syslog?

- eBPF fires at the exact kernel hook point with nanosecond precision.
- No log parsing, no regex, no ambiguity about field format.
- Much lower overhead than auditd (which writes to disk first).
- Ring buffer transport avoids the kernel log bottleneck entirely.

### Why read /proc in userland instead of capturing everything in BPF?

- BPF stack is 512 bytes. Capturing variable-length argv requires
  multiple `bpf_probe_read_user()` calls and truncation is inevitable.
- `/proc/PID/cmdline` is the canonical, complete source. (Exception: the
  first 4 KiB of argv is now also captured in-kernel at exec time, so
  short-lived processes are not lost to the /proc race and the auditd
  `EXECVE` records are reliable; /proc remains the fallback.)
- Keeping BPF programs small reduces verifier complexity.
- The BPF program captures only what's needed to **identify** the event
  (pid, ppid, uid, filename). Richer fields are reconstructed in userland.

### Event ID 200: auditd-compatible records (`--audit-mode ebpf`)

`lib/provider/ebpf/audit*.go` plus `bpf/audit_monitor.c` and the argv capture
in `bpf/exec_monitor.c` replace the auditd rules that the SigmaHQ
`linux/auditd` rules document as prerequisites. Records carry raw auditd fields
(`type`, `SYSCALL`, `exe`, `comm`, `key`, `a0..aN`, `name`, `nametype`, ...).

- `audit_monitor.c`: one tracepoint per syscall (`sys_enter_*`), one shared
  ring buffer, op codes mirrored in `audit.go` (`auditOp*`). Tracepoints that
  do not exist on the running kernel/arch are skipped at attach time. Where
  the security-hook monitor (below) attached, the tracepoints it covers are
  not loaded.
- Path syscalls are pre-filtered by the `watch_prefixes` LPM trie, populated
  from `audit_watch.go`; user space then applies the precise glob + `-p`
  permission match. **Adding a watched path = add a `watchRule`.**
- `audit_rules_test.go` replays synthetic activity through the real Sigma
  auditd rules (`AURORA_SIGMA_AUDITD_RULES`, default `~/sigma/rules/linux/auditd`)
  and requires every loadable rule to fire. Extend it when new rules appear upstream.

Kernel gotcha: recent kernels refuse to attach a syscall tracepoint program that
reads `ctx->args[k]` beyond the syscall's real argument count (EACCES on
attach), so `begin()` takes the argument count per syscall. cilium/ebpf >= 0.22
is also required for the BTF layout of 7.x kernels.

### Syslog input and logsource routing (Event ID 300)

`lib/provider/syslog` (optional) emits `message/program/pid/hostname/...`
events. Events may implement `sigma.ServiceProvider` (`Services() []string`);
the consumer evaluates a rule that names a logsource `service` only against
events listing it (audit records: `auditd`; syslog lines: `syslog` plus
per-program services such as `sshd`). Rules without a service see every event.
`Config.LogsourceServices` tells the consumer which services are collected;
rules for others are excluded at startup.

### Sigma engine (`third_party/go-sigma-rule-engine`, upstream v0.3.0 + Aurora patches)

The engine is vendored as an in-repo package (no `replace` directive). It is
upstream v0.3.0 with Aurora patches, detailed in its README: string
matching is case-insensitive (ASCII-only folding) as the Sigma specification
requires, `|cased` restores case-sensitive matching, `|re|i`, `|re|m`, `|re|s`
become Go inline regex flags, and values written as `/.../` are plain values
instead of upstream's case-sensitive regex shortcut. `newRuleFieldPattern` in `matchdetails.go` mirrors these
rules for match evidence; keep the two in sync.

The engine also loads `|all` keyword maps, integer keywords, `selection_*`
keyword lists and rules that contain `---` inside a value, supports `|cidr`,
and treats `not` over fields the event lacks as true, so `selection and not
filter` fires when the event has no filter field. `evalBranchForEvidence` in
`matchdetails.go` re-implements `NodeNot` for match evidence and must agree
with `NodeNot.Match`. All 244 rules of the shipped set load (SigmaHQ release
r2026-07-01: 210 from `rules/linux`, 34 from `rules-emerging-threats`).

Wildcard-free and `*`-only string values use `ContainsPattern` and
`StarPattern` instead of the glob engine; `describeStringMatcherPatterns` in
`matchdetails.go` reports all three as `<glob>` so evidence is unchanged.
`fast_matchers_test.go` checks them against the glob engine and an independent
reference matcher over millions of random inputs.

`Tree.CanMatch` and `Tree.MissingFields` check a rule against the fields an
event source can emit. The consumer's `Config.FieldKnown` (built by
`fieldCatalog` in `cmd/aurora/agent/agent.go` from `lib/provider/ebpf/fields.go`
and the syslog provider's `KnownFields`) excludes rules that need a field no
enabled source emits. When a provider starts emitting a new field, add it to
the catalog, or rules that use it are excluded. `TestAuditRecordsTriggerSigmaAuditdRules`
runs with the check on, so a catalog gap for an auditd rule fails it.

Rules excluded by field, and rules that could not be loaded, get one warning
each at startup. Rules excluded by logsource (product/service) are expected on
most hosts: they get one summary notice naming the services and the flags that
collect them, and a debug line each. `--strict-rules` fails startup on rules
that could not be loaded or are excluded by field, not on those excluded by
logsource (`ExcludedRule.NotApplicable`).

One rule file never stops the load. A rule that does not parse, a `*yml` file
that cannot be read and a subdirectory that cannot be listed are entries in
`Ruleset.Skipped`, and `NewRuleset` turns a panic while parsing one rule into
such an entry (the condition lexer, which runs in its own goroutine, sends its
panic to the parser as an error). Only a `--rules` directory that cannot be
read fails startup.

`--dry-run` stops `Agent.Run` after the Sigma and IOC consumers loaded, before
tracefs, eBPF, DNS and the other providers, and opens no outputs, so it runs
without root. `finishDryRun` fails on `SigmaConsumer.FailedRules` and
`ioc.Consumer.SkippedLines`. `--strict-rules` failures already stop it while
the rules load.

### Security-hook file/network monitor (`bpf/audit_hooks.c`, `audit_hooks.go`, `watch_registry.go`)

fentry programs on `security_file_open`, `security_path_*`, `security_inode_setattr`,
`security_file_truncate`, `security_socket_connect`, `security_syslog` and the
module-load hooks. Matching is by inode (`watch_inodes`, keyed by
`(i_ino, sb->s_dev)`; userland takes the device from `/proc/self/mountinfo`
because `stat`'s `st_dev` differs on btrfs subvolumes) plus leaf names
(`watch_names`) for writes/creations in other mount namespaces. Paths are
resolved in-kernel (`bpf/aurora_path.h`, `bpf_loop`) only on hits.
`hookCoverage` in `listener_audit.go` decides, per hook that attached, which
tracepoint programs of `audit_monitor.c` are skipped (per-operation fallback).

Inode numbers are reused as soon as a file is deleted, so a key must not
outlive its file. fexit programs on `security_inode_unlink`, `_rmdir` and
`_rename` (these exist without `CONFIG_SECURITY_PATH`) delete the key when
the last link of a watched inode goes. In userland, `resolveHookName` names
an inode hit after the watched file only while that path still resolves to
the registered key (`watchEntry.key`); otherwise the record is named by the
kernel path. Removals of watched names trigger a registry re-sync. Without
this, `userdel -r` made new files such as `/etc/group+` show up as
`/home/<user>/.bashrc`.

Variants and fallbacks (see [Kernel support](detection.md#kernel-support)):
- `audit_hooks.c` / `tamper_hooks.c` are built twice: default (path walk via
  `bpf_loop`, 5.17+) and `-DAURORA_LEGACY` (`auditHooksLegacy`,
  `tamperHooksLegacy`: 8 unrolled path steps, partial paths flagged with
  `HOOK_F_PATH*_PARTIAL`). `loadHookCollection` tries the default first.
  Force the legacy build on a new kernel with `AURORA_BPF_LEGACY=1` (testing).
- `syscall_hooks.c` covers sysinfo/personality/memfd_create/delete_module on
  the per-ABI entry points (native + compat). It is built per architecture
  (`-target amd64,arm64`) and shares `hook_events`/`self_pids` with
  `audit_hooks.c` through `MapReplacements`. `aurora_hooks.h` holds the shared
  event layout.
- `self_exec_id` was u32 before 5.9: read it with `bpf_core_field_size`.

Gotchas learned the hard way:
- `BPF_CORE_READ(c->field, ...)` where `c` is a local struct roots the CO-RE
  relocation at that local type and gets poisoned (`0xbad2310`): copy the
  pointer into a local variable first.
- Variable sizes for `bpf_probe_read_*`: `barrier_var(x)` then `x &= MASK`
  (the AND must be the last operation the verifier sees).
- Avoid big bounded loops: verification time explodes (the first version took
  50 s and hit 1M instructions); use `bpf_loop` callbacks.
- `security_inode_setattr` gained an idmap/userns first argument in 5.12.

### Process identity

Audit events carry the task start time (`start_boottime`). `identity.go` caches
exe/auid per pid at exec time and validates any `/proc` fallback against
`/proc/PID/stat` starttime, so exited or pid-reused processes are never
misattributed.

### Anti-tamper (`tamper*.go`, `bpf/tamper_{hooks,monitor,lsm}.c`, `bpf/whoami.c`, `agent/tamper.go`)

- `whoami.c`: learns Aurora's pid as the kernel sees it (pid namespaces);
  every self-exclusion/protection map is keyed by it.
- `tamper_hooks.c`: detection on security hooks (`task_kill`,
  `file_send_sigiotask`, `ptrace_access_check`, `task_setnice/scheduler/ioprio`,
  `bpf`, `bpf_map`, `bpf_prog`, `file_open` for control files). Fatal signals
  are also written to the pinned `aurora_last_fatal` map so the next instance
  can name the killer. `tamper_monitor.c` (tracepoints) is the fallback.
  `security_bpf` and the syscall tracepoints run *before* the kernel's
  permission checks: report nothing from them without a check of the caller's
  capabilities (`aurora_cred.h`), or any local user can flood the alerts.
  Program loads are reported from `security_bpf_prog`, which runs once the
  verifier has accepted the program. `bpf_link_settle` and `bpf_link_new_fd`
  are no use as hooks: the compiler inlines them into their callers.
- `tamper_prog.go`: decides from the instructions whether a loaded program can
  do nothing (libbpf's feature probes) and needs no alert.
- `tamper_lsm.c`: BPF-LSM deny hooks, loaded only in `enforce` mode and only
  if BPF-LSM is active; trusted actors are Aurora, pid 1 and the target's
  real parent. Object protection is scoped to Aurora's own program/map/link
  IDs (`ProtectObjects`).
- `tamper_scan.go`: periodic inventory of foreign programs; helper calls are
  matched by helper ID and by `/proc/kallsyms` address offset (kernels dump
  helper calls as `fn - __bpf_call_base`).
- `tamper_canary.go`: the agent re-execs itself with `__aurora_canary__` as a
  probe; `Observe()` must see every event first and claims canary events.
- Live test: `AURORA_LIVE_TAMPER_TEST=1 go test ./lib/provider/ebpf -run TestLiveTamper -v`
  as root (needs BPF-LSM and bpftool; enforcement ends when the test closes
  the sensor). Add `AURORA_BPF_LEGACY=1` to exercise the pre-5.17 build.
- Never test the canary by re-executing the Go test binary: it re-runs the
  whole suite recursively.

### Why BPF ring buffer and not perf buffer?

- Ring buffer is globally ordered (critical for parent→child correlation).
- Memory-efficient: single shared buffer vs per-CPU waste.
- Variable-size reserve/commit vs fixed-size padding.
- There is no perf-buffer fallback, which is why kernels before 5.8 are not
  supported.

### Why a patched copy of markuskont/go-sigma-rule-engine?

- Aurora is open source, so it needs an open-source engine that it can
  ship and change.
- go-sigma-rule-engine is public (Apache-2.0); upstream has been inactive since September 2023, so Aurora carries a patched copy in `third_party/`.
- Its API is `Select(key)` + `Keywords()` on the event.

### Who fills the correlator, and how big it gets

Only the eBPF listener stores process data in the correlator, in
`parseExecEventDetails()`, before the event is handed on: the next exec record
(a fast child) finds its parent, and so do children of processes whose events
the agent drops (`--process-exclude`, canary). The distributor only reads the
cache through the enrichment functions, which never change the cached fields.

The cache is keyed by pid, and pids are reused, so entries hold the process's
start time and the exec's ID and time. `parentOf` (`alertfields.go`) uses a
parent entry only if the running parent has that start time or, once it has
exited, if the entry is not younger than the child. The distributor does not
fill in a parent that `parentOf` left out.

Alerts on all events but execs get `CommandLine`, `ParentImage` and
`ParentCommandLine` (auditd-style records also `audit_rule`, those of `mknod`
also `name` and `file_type`) through
`provider.AlertFielder`, which `sigma.AlertEventFields` calls after a match of
a rule or IOC. They must not become event fields: the auditd rules' keyword
lists search every field of a record, and looking them up for every event would
cost too much. The exec event of a process can still be queued when its next
event raises an alert, so the lookup waits up to 50 ms while the exec reader is
behind the event. IOC alerts have no rate limit, so `waitBudget` caps these
waits at a tenth of the time.

### Which program an event is about

File, network and BPF events carry the pid, the process's start time and its
`self_exec_id` (`bpf/aurora_task.h`), because the process is often gone, and its
pid reused, when userland reads the event. `programOf` (`exec_exe.go`) looks for
that program in this order:

1. the correlator, if the exec event has been handled
2. the map `exe_paths`, which `exec_exe.c` fills at every exec. The exec reader
   deletes an entry only after it has filled the correlator.
3. the correlator again, for a later exec of the same process: in `cmd > file`
   the shell's child opens the file and then becomes `cmd`
4. `/proc/PID/exe`, if the start time is right. The answer is cached per exec
   (`procExes`): a busy service older than Aurora comes here with every event.
5. the parent's program, if the process has its parent's exec ID: a fork keeps
   the ID and every exec raises it, so the child never exec'd

`/proc/PID/exe` names the new program a moment before `sched_process_exec`
fires. If it differs from the parent's program although the exec ID is still
the parent's, the process is in the middle of that exec.

Command lines, images and working directories are controlled by whoever starts
a process, so the cache is bounded by memory as well as by entries
(`lib/sizedlru`): `--correlation-cache` entries (16384) within
`--correlation-cache-mb` (64 MiB) of estimated heap. Ordinary entries take
about 600 bytes, so the entry limit binds first; the byte budget only evicts
early when the average entry exceeds 4 KiB, for instance when someone starts
thousands of processes with 32 KiB arguments, which with an entry limit alone
held about 640 MiB. Entries are never truncated, so `ParentCommandLine` keeps
full fidelity. The estimate (`sizedlru.StringBytes`) includes Go's allocation
rounding: a 32 KiB command line with the truncation marker occupies 40 KiB.
The identity cache of the audit records (exe and auid per pid) uses the same
type with a fixed 16 MiB budget. The user cache holds at most 256 short
usernames and needs no byte bound.

The agent also sets a soft Go memory limit at 80% of the lowest cgroup memory
limit (`memory.max` or `memory.high` of its cgroup or an ancestor, or cgroup
v1 `memory.limit_in_bytes`), so garbage alone cannot push it into the cgroup's
OOM killer; the remaining 20% are for memory the cgroup charges but Go does not
see (BPF maps and ring buffers, socket buffers). `GOMEMLIMIT` in the
environment takes precedence.

### Logsource routing and the log source YAML files

The Sigma consumer routes rules itself: at load time it records each rule's
logsource category and service, excludes rules for products or services
Aurora does not collect, and in `HandleEvent()` evaluates only the rules whose
category matches the event's Event ID (1, 3, 11; Event ID 100 sees only
category-less rules) and whose service the event lists.

`resources/log-sources/` holds early mapping files in the format of the
Windows Aurora agent's ETW log source files. Nothing reads them; they are not
part of the release package.

### Literal prefilter

Evaluating a rule scans a field value once per pattern, so without help an
event costs rules x patterns x field bytes: an exec with two 4 KB command
lines took about 1 ms against the SigmaHQ linux rules, 32 KB ones about 9 ms,
on the ring-buffer reader goroutines. Most rules need a literal the event does
not have. At load time `lib/consumer/sigma/prefilter.go` takes each rule's
`Tree.RequiredAtoms()` (a necessary condition: clauses of literals that must
occur in a field or a keyword value, see the engine's README) and builds one
case-folding Aho-Corasick automaton (`LiteralSet`) over all of them. Per
event, it scans each field value once, when a rule first needs it, and skips
the rules with a clause none of whose literals occur. The others are
evaluated as before, so results do not change. A rule keeps its cheapest
clause, and further clauses while its literals stay within 1 KiB, and rules
are added smallest first while the transition table stays within 16 MiB; a rule without
literals (only regexes, for example) or that does not fit is evaluated for
every event. The default rule set (rules/linux plus emerging threats) needs
about 4 MB. `BenchmarkHandleEventLongFields` compares both ways; the
differential tests in `prefilter_test.go` (engine and consumer) check that the
prefilter never changes a result.

---

## 10. Status and Open Work

Implemented and covered by tests: the providers, enrichment, the Sigma and
IOC consumers, logsource routing, the auditd-compatible records, syslog input,
anti-tamper, output sinks, config file support, and the install and
maintenance tooling. The open items below were checked against the code on
`master` for v0.5.3.

### Verification

- Not yet verified: most kernels from 5.8 to 5.16, arm64 distribution kernels
  from 6.0 on, and runs of more than 24 hours. Tested so far: Ubuntu 20.04 with
  the 5.11, 5.13 and 5.15 HWE kernels (work), with the 5.8 HWE and 5.10 OEM
  kernels (no BTF, exit at startup), Ubuntu 22.04 arm64 5.15 in QEMU
  (syscall-tracepoint fallback), Debian 12 x86-64 6.1 in QEMU and Docker
  Desktop's arm64 6.12 kernel (security hooks). See [Kernel support](detection.md#kernel-support).
- No CI job loads the eBPF programs and checks real kernel events. A
  privileged integration test (exec a marker command, assert the event and a
  Sigma match) would close that gap.

### Sigma engine

- The syslog input does not parse key=value pairs out of sudo log lines, so
  the emerging-threats rule `lnx_sudo_exploit_cve_2019_14287` (it tests a
  `USER` field) is excluded as never matching. Parsing them in
  `lib/provider/syslog` would make it work.
- The emerging-threats rule
  `lnx_auditd_exploit_cve_2026_31431_af_alg_socket_creation` needs `SYSCALL`
  records for `socket()` (AF_ALG). The audit provider does not build them, and
  the field check cannot tell, because `SYSCALL` and `a0` are known fields. A
  `socket` syscall-entry program in the audit provider would make it work.

### Ring buffer size configurability

The `--ringbuf-size` flag is validated but not passed to the BPF programs; the
agent logs a warning when it is changed. The sizes are hardcoded in the C
sources (8 MB for exec, 4 MB for file/net). Overriding them would use
`MapSpec.MaxEntries` before loading the collection.

### Process termination tracking

The correlator cache only grows up to its entry and memory bounds (LRU evicts
old entries). Start times catch reused pids with one exception: a parent that
never exec'd and has exited can be taken for the previous owner of its pid,
because that entry is older than the child too. A `sched_process_exit`
tracepoint would close that gap, allow explicit cache cleanup and enable
`process_termination` events for lifetime analysis.

---

## 11. Code Conventions

- **Go version**: 1.25+ (as specified in go.mod; cilium/ebpf v0.22 requires it).
- **Package naming**: lowercase, single-word where possible.
- **Error handling**: Always wrap with `fmt.Errorf("context: %w", err)`.
- **Logging**: Use `logrus` throughout. Field-based logging, not string interpolation.
- **Build tags**: `//go:build !linux` for non-Linux stubs, `//go:build linux` for Linux-only code and tests. Tests that need root or external data skip unless an environment variable enables them (see section 8).
- **BPF C code**: SPDX license header, `//go:build ignore` to prevent Go from compiling `.c` files, SEC annotations for bpf2go.
- **Field names**: Match Sigma field names exactly (PascalCase: `Image`, `CommandLine`, `TargetFilename`, `DestinationIp`; raw auditd names for audit records).
