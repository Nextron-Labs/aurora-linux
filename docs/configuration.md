# Configuration

- [Flags](#flags)
- [Config file](#config-file)
- [Alert format](#alert-format)

## Flags

Aurora checks its flags at startup and exits with a clear error if one is invalid.

### Rules and IOCs

| Flag | Default | Description |
|---|---|---|
| `--rules <dir>` | required | Sigma rule folder, searched recursively. Repeatable. |
| `--min-level <level>` | `medium` | Load only rules at or above `info`, `low`, `medium`, `high` or `critical`. Informational and low rules describe common activity and produce most of the matches on a busy host. |
| `--strict-rules` | off | Fail at startup if a rule can't be loaded, or if its log source is collected but it can never match. Rules for a log source this host doesn't collect don't count. |
| `--dry-run` | off | Load the configuration, the rules and the IOC files, report problems and exit without collecting events. Needs no root. Fails if a rule or an IOC line can't be loaded, and with `--strict-rules` also if a rule can never match. Use it to check rules before a rollout or in CI. |
| `--filename-iocs <file>` | `resources/iocs/filename-iocs.txt` next to the binary | Filename IOCs, one `REGEX;SCORE[;FALSE_POSITIVE_REGEX]` per line. |
| `--c2-iocs <file>` | `resources/iocs/c2-iocs.txt` next to the binary | C2 IOCs, one IP or domain per line. Domains need [DNS correlation](detection.md#dns-correlation) and match outbound connections only. |

If a default IOC file is missing, Aurora warns and runs without it. If a file you set explicitly can't be read, startup fails. Malformed IOC lines are skipped with a warning, and `--dry-run` fails on them.

### Event sources

| Flag | Default | Description |
|---|---|---|
| `--audit-mode <mode>` | `ebpf` | Source of auditd-style records: `ebpf` (built in), `auditd` (read the audit log instead), `both` or `off`. |
| `--audit-log <file>` | `/var/log/audit/audit.log` | auditd log to read in `auditd` or `both` mode. Repeatable. Without `--audit-mode` it implies `auditd`. |
| `--syslog-log <file>` | off | Syslog file to follow, e.g. `/var/log/auth.log`. Repeatable. Must not be Aurora's own log file. |
| `--syslog-journal` | off | Also follow the systemd journal (needs `journalctl`). |
| `--process-exclude <text>` | off | Drop events whose `Image`, `CommandLine`, `ParentImage` or `ParentCommandLine` contains this text (case-insensitive, one value). Doesn't apply to auditd-style records or syslog lines. |

### Output

| Flag | Default | Description |
|---|---|---|
| `--json` | off | JSON output instead of text. |
| `-l, --logfile <path>` | off | Also write alerts to this file. Its folder must exist. |
| `--logfile-format` | `syslog`, or `json` with `--json` | `syslog` or `json`. |
| `--tcp-target <host:port>` | off | Send alerts over TCP. |
| `--tcp-format` | `syslog`, or `json` with `--json` | `syslog` or `json`. |
| `--udp-target <host:port>` | off | Send alerts over UDP. |
| `--udp-format` | `syslog`, or `json` with `--json` | `syslog` or `json`. |
| `--no-stdout` | off | Don't print alerts to standard output. Needs a log file, TCP or UDP target. Aurora's own status messages still go to standard error. |
| `--throttle-rate <n>` | `1.0` | Maximum alerts per rule per second. `0` turns throttling off. |
| `--throttle-burst <n>` | `5` | Burst allowed per rule while throttling. |

The log file, TCP and UDP targets receive Sigma, IOC and tamper alerts. A problem with one of them doesn't keep alerts from the others.

If an alert can't be written to the log file, for example because the disk is full, it stays missing there. Aurora tries the file again with the next alert. The first part of an alert that still fitted on the disk stays in the file as an incomplete line. The next alert starts on a new line.

Alerts for a TCP or UDP target go through a queue in memory, so a slow or unreachable receiver never holds up event collection, standard output or the log file. For each target:

- The queue holds up to 4096 alerts or 8 MiB. When it is full, new alerts for that target are dropped. Standard output and the log file still get them.
- Alerts go out in order over one connection, opened with the first alert. If a TCP receiver has closed it since the last alert, Aurora opens a new one before it sends the next. If the target can't be reached, Aurora retries with backoff (about 0.5 s, doubling up to 30 s) and sends the queue once the target is back.
- A TCP connection that takes no data for 30 s is replaced. An alert that a broken connection cut off is dropped, not sent again, so the receiver never gets a truncated line followed by the same alert in full. It may still get the truncated part.
- At shutdown Aurora waits up to 2 s per target for the queue to go out. What is left is dropped.

Missing alerts are counted in `logfile_alerts_dropped`, `tcp_alerts_dropped` and `udp_alerts_dropped` in the statistics line (`--stats-interval`) and the final statistics. On standard error, Aurora warns when it can't write to the log file, when it can't reach a target and when it drops alerts for one, and says when it works again. It warns about missing alerts at most once a minute per output.

UDP has no delivery guarantee: a datagram that the receiver doesn't get is not counted as dropped. The same goes for TCP data that was sent just before a connection broke, or that the receiving system accepted but the receiver never read.

### Protection and operation

| Flag | Default | Description |
|---|---|---|
| `--tamper-protection <mode>` | `detect` | `detect`, `enforce` (also block, needs BPF-LSM) or `off`. See [Anti-tamper](anti-tamper.md). |
| `--low-prio` | off | Run with lower CPU priority (nice 10). |
| `--stats-interval <s>` | `60` | Log [processing statistics](#processing-statistics) every n seconds. `0` turns it off. |
| `--pprof-socket <path>` | `pprof.sock` in the service's runtime directory (`/run/aurora-linux`), otherwise off | Unix socket for [profiling](installation.md#profiling), for root only. `off` turns it off. |
| `--pprof-listen <host:port>` | off | The same on a TCP port, for every local user. Loopback addresses only. |
| `-v, --verbose` | off | Debug logging. |
| `--trace` | off | Log every observed event (very verbose). |

### Tuning (rarely needed)

| Flag | Default | Description |
|---|---|---|
| `--correlation-cache <n>` | `16384` | Maximum entries in the parent process cache. |
| `--correlation-cache-mb <n>` | `64` | Memory budget of the parent process cache in MiB. Least recently used entries are evicted beyond it, so long command lines cannot grow the cache past it. Ordinary hosts stay far below it with 16384 entries. |
| `--sigma-no-collapse-ws` | on | Don't collapse whitespace when matching. Saves memory and CPU; set `=false` for the old behavior. |
| `--ringbuf-size <pages>` | `2048` | Has no effect yet: the ring buffer sizes are fixed. Must be a power of two. |

When its cgroup has a memory limit (the service's `MemoryMax=` or `MemoryHigh=`), Aurora sets a soft Go memory limit at 80% of it, so the garbage collector works harder before the kernel's OOM killer would stop the service. Set `GOMEMLIMIT` in the environment to choose the limit yourself.

### Processing statistics

The statistics line on standard error shows, besides the event and match counts, what Aurora itself uses:

| Field | Meaning |
|---|---|
| `cpu_pct` | CPU use since the previous line, as a share of one core |
| `rss_bytes`, `heap_bytes` | Memory of the process in RAM, and the part in Go's heap objects |
| `bpf_map_bytes` | Memory of Aurora's eBPF maps in the kernel |
| `cgroup_bytes` | Memory of the service as the kernel counts it for `MemoryMax=`, including eBPF maps and cached files |

## Config file

`-c, --config <file>` reads options from a YAML file. The keys are the long flag names. Flags given on the command line override the file.

```yaml
rules:
  - /opt/aurora-linux/sigma-rules/rules/linux
min-level: high
logfile: /var/log/aurora-linux/aurora.log
logfile-format: json
tcp-target: siem.example.com:514
tcp-format: json
syslog-log:
  - /var/log/auth.log
```

List options such as `rules`, `audit-log` and `syslog-log` take a YAML list. A flag given on the command line replaces the file's list, it doesn't add to it.

The systemd service doesn't use a config file. It takes its flags from `/opt/aurora-linux/config/aurora.env`, see [Installation](installation.md#service-configuration).

## Alert format

An alert in JSON (`--json`), shortened:

```json
{
  "timestamp": "2026-12-27T18:45:25.496204117Z",
  "level": "low",
  "message": "Sigma match",
  "alert_type": "sigma",
  "alert_id": "04e81d8d-51dc-4369-a3ee-1ddcfeec2dfe",
  "agent_run_id": "R-s5ec9a3g81da",
  "agent_hostname": "web01",
  "agent_version": "0.5.2",
  "rule_id": "e2072cab-8c9a-459b-b63c-40ae79e27031",
  "rule_title": "Decode Base64 Encoded Text",
  "sigma_match_strings": ["selection: '-d' in CommandLine", "selection: '/base64' in Image"],
  "event_id": 1,
  "event_source": "LinuxEBPF:ProcessExec",
  "Image": "/usr/bin/base64",
  "CommandLine": "base64 -d /tmp/encoded_payload.b64",
  "ParentImage": "/usr/bin/bash",
  "User": "root"
}
```

All fields, the other alert types and the text and syslog formats are specified in [Log format](log-format.md). There is also a [JSON Schema](alert-schema.json).
