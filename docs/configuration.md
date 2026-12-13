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
| `--c2-iocs <file>` | `resources/iocs/c2-iocs.txt` next to the binary | C2 IOCs, one IP or domain per line. Only IPs can match today. |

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

The log file, TCP and UDP targets receive Sigma, IOC and tamper alerts.

Alerts for a TCP or UDP target go through a queue in memory, so a slow or unreachable receiver never holds up event collection, standard output or the log file. For each target:

- The queue holds up to 4096 alerts or 8 MiB. When it is full, new alerts for that target are dropped. Standard output and the log file still get them.
- Alerts go out in order over one connection, opened with the first alert. If the target can't be reached, Aurora retries with backoff (about 0.5 s, doubling up to 30 s) and sends the queue once the target is back.
- A TCP connection that takes no data for 30 s is replaced. An alert that a broken connection cut off is dropped, not sent again, so the receiver never gets a truncated line followed by the same alert in full. It may still get the truncated part.
- At shutdown Aurora waits up to 2 s per target for the queue to go out. What is left is dropped.
- Dropped alerts are counted in `tcp_alerts_dropped` and `udp_alerts_dropped` in the statistics line (`--stats-interval`) and the final statistics. On standard error, Aurora warns when it can't reach a target and when it drops alerts for one (at most once a minute), and says when delivery resumes.

UDP has no delivery guarantee: a datagram that the receiver doesn't get is not counted as dropped. The same goes for TCP data that was sent just before a connection broke.

### Protection and operation

| Flag | Default | Description |
|---|---|---|
| `--tamper-protection <mode>` | `detect` | `detect`, `enforce` (also block, needs BPF-LSM) or `off`. See [Anti-tamper](anti-tamper.md). |
| `--low-prio` | off | Run with lower CPU priority (nice 10). |
| `--stats-interval <s>` | `60` | Log processing statistics every n seconds. `0` turns it off. |
| `--pprof-listen <host:port>` | off | Local pprof endpoint for profiling. Loopback addresses only. |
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

A complete Sigma alert in JSON (`--json`):

```json
{
  "level": "low",
  "message": "Sigma match",
  "alert_type": "sigma",
  "alert_id": "04e81d8d-51dc-4369-a3ee-1ddcfeec2dfe",
  "agent_run_id": "R-31xj6y01vqz6",
  "agent_hostname": "web01",
  "agent_version": "0.3.0",
  "sigma_tags": ["attack.stealth", "attack.t1027"],
  "sigma_match_selections": ["selection"],
  "sigma_match_fields": ["CommandLine", "Image"],
  "sigma_match_details": {
    "CommandLine": ["-d"],
    "Image": ["/base64"]
  },
  "sigma_match_strings": ["selection: '-d' in CommandLine", "selection: '/base64' in Image"],
  "rule_id": "e2072cab-8c9a-459b-b63c-40ae79e27031",
  "rule_title": "Decode Base64 Encoded Text",
  "rule_level": "low",
  "rule_status": "test",
  "rule_author": "Daniil Yugoslavskiy, oscd.community",
  "rule_description": "Detects usage of base64 utility to decode arbitrary base64-encoded text",
  "rule_date": "2020-10-19",
  "rule_modified": "2021-11-27",
  "rule_tags": ["attack.stealth", "attack.t1027"],
  "rule_falsepositives": ["Legitimate activities"],
  "rule_references": ["https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1027/T1027.md"],
  "rule_path": "/opt/aurora-linux/sigma-rules/rules/linux/process_creation/proc_creation_lnx_base64_decode.yml",
  "Image": "/usr/bin/base64",
  "CommandLine": "base64 -d /tmp/encoded_payload.b64",
  "CurrentDirectory": "/root",
  "ParentImage": "/usr/bin/bash",
  "ParentCommandLine": "bash",
  "User": "root",
  "LogonId": "0",
  "ProcessId": "8421",
  "ParentProcessId": "8400",
  "timestamp": "2026-11-30T12:00:00.018417Z"
}
```

- **`alert_type`** is `sigma`, `ioc` or `tamper`.
- **`alert_id`** is unique per alert and the same in every output, so copies of one alert can be matched up.
- **`agent_run_id`** is new on every start of Aurora. The `Configuration` status line has it too. `agent_hostname` and `agent_version` say where the alert comes from.
- **`level`** is the rule's level: `informational`, `low`, `medium`, `high` or `critical`. IOC and tamper alerts use the same scale. Aurora's own status lines keep `info`, `warning` and `error`.
- **`timestamp`** is when the event happened.
- **`rule_*`** fields say which rule matched and carry its metadata.
- **`sigma_match_*`** fields say why it matched: the rule's detection items (`sigma_match_selections`) and, for each, the patterns and fields.
- **`audit_rule`, `CommandLine`, `ParentImage`, `ParentCommandLine`** are added to alerts on [auditd-style records](detection.md#alerts-on-auditd-style-records).
- **All other fields** come from the event. They are strings. An event field whose name collides with an alert field, or is `timestamp`, `level` or `message`, gets an `event_` prefix. A syslog line's text, for example, is in `event_message`.
- **Secrets** in command lines (passwords, tokens, cookies) are redacted.

All alerts follow one flat layout; only `sigma_match_details` is nested. [alert-schema.json](alert-schema.json) describes it as a JSON Schema, and Aurora's tests check its alerts against that schema.

In text output the level is the word after the timestamp (`LOW Sigma match ...`). In syslog output it sets the severity:

| Level | Syslog severity |
|---|---|
| critical | 2 (crit) |
| high | 3 (err) |
| medium | 4 (warning) |
| low | 5 (notice) |
| informational | 6 (info) |

Other alert types:

- **IOC alerts** have `alert_type=ioc`, `"message": "IOC match"` and the fields `ioc_type`, `ioc_field`, `ioc_value`, `ioc_score` and `ioc_level`. See [Detection](detection.md#ioc-matching).
- **Tamper alerts** have `alert_type=tamper`, `tamper_kind`, `tamper_severity` and the actor's pid, executable and command line. See [Anti-tamper](anti-tamper.md).
