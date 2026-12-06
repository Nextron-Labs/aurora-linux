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
| `--json-format` | `thor-v3` | Layout of JSON output: `thor-v3` for the [THOR JSON log format 3.0.0](#thor-v3-output), or `aurora` for the layout earlier versions wrote. |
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

JSON output (`--json`) uses the [THOR JSON log format 3.0.0](#thor-v3-output) by default. A complete Sigma alert:

```json
{
  "ancestors": null,
  "derivatives": null,
  "log_version": "v3.0.0",
  "message": "Sigma match: Decode Base64 Encoded Text",
  "meta": {
    "event_id": "887f812c-4d55-4aec-bc89-75d94d819795",
    "hostname": "web01",
    "level": "Notice",
    "module": "Sigma",
    "scan_id": "S-pSxgCmyvvfs",
    "time": "2026-11-30T12:00:00.018417Z"
  },
  "reason_count": 1,
  "reasons": [
    {
      "matched": [
        {
          "context": {
            "data": "base64 -d /tmp/encoded_payload.b64",
            "encoding": "plain"
          },
          "data": {
            "data": "-d",
            "encoding": "plain"
          },
          "field": "/command",
          "offset": 7
        },
        {
          "context": {
            "data": "/usr/bin/base64",
            "encoding": "plain"
          },
          "data": {
            "data": "/base64",
            "encoding": "plain"
          },
          "field": "/image/path",
          "offset": 8
        }
      ],
      "signature": {
        "author": "Daniil Yugoslavskiy, oscd.community",
        "date": "2021-11-27",
        "description": "Detects usage of base64 utility to decode arbitrary base64-encoded text",
        "false_positives": [
          "Legitimate activities"
        ],
        "id": "e2072cab-8c9a-459b-b63c-40ae79e27031",
        "kind": "Sigma Rule",
        "origin": "custom",
        "reference": [
          "https://github.com/redcanaryco/atomic-red-team/blob/f339e7da7d05f6057fdfcdd3742bfcf365fee2a9/atomics/T1027/T1027.md"
        ],
        "rule_name": "Decode Base64 Encoded Text",
        "score": 40,
        "tags": [
          "attack.stealth",
          "attack.t1027"
        ]
      },
      "summary": "Sigma rule Decode Base64 Encoded Text (selection)",
      "type": "reason"
    }
  ],
  "score": 40,
  "subject": {
    "command": "base64 -d /tmp/encoded_payload.b64",
    "connection_count": 0,
    "connections": [],
    "created": "2026-11-30T12:00:00.018417Z",
    "handles": [],
    "image": {
      "exists": "unknown",
      "extension": "",
      "path": "/usr/bin/base64",
      "type": "file"
    },
    "listen_ports": null,
    "name": "base64",
    "owner": "root",
    "parent_info": {
      "command": "bash",
      "exe": "/usr/bin/bash",
      "pid": 8400
    },
    "pid": 8421,
    "session": "0",
    "threads": [],
    "tree": null,
    "type": "process"
  },
  "type": "THOR assessment"
}
```

- **`score`** and **`meta.level`** follow the rule's level, see [Score and level](#score-and-level).
- **`subject`** is the object the event is about; its type depends on the event source, see [Subjects](#subjects).
- **`reasons`** has one entry for each detection item of the rule that matched, named in `summary`. `matched` shows the event values, see [Reasons](#reasons).
- **Secrets** in command lines (passwords, tokens) are redacted.

Other alert types:

- **IOC alerts** are `THOR assessment` events from the module `IOC`. The signature `kind` is `Filename IOC` or `Domain IOC` and `score` is the IOC's score. See [Detection](detection.md#ioc-matching).
- **Tamper alerts** are `THOR assessment` events from the module `Tamper`. `score` and `meta.level` follow `tamper_severity` the way they follow a Sigma rule's level, so a critical tamper alert is an `Alert`. The subject is an `audit log entry` with `tamper_kind`, `tamper_severity` and the actor's pid, executable and command line. See [Anti-tamper](anti-tamper.md).

## THOR v3 output

JSON output uses the [THOR JSON log format, version 3.0.0](https://github.com/NextronSystems/jsonlog), so that Aurora and THOR logs share one structure. It applies wherever Aurora writes JSON: standard output with `--json`, and the log file, TCP and UDP outputs with the `json` format. `--json-format aurora` selects the layout that earlier versions of Aurora wrote, see [Aurora layout](#aurora-layout---json-format-aurora).

Every line is one event with `"log_version": "v3.0.0"`:

- **`THOR assessment`** for a Sigma or IOC match and for a tamper alert. It has `meta`, `message`, `score`, `subject` (the object the event is about), `reasons`, `reason_count`, `ancestors` and `derivatives`, and `issues` when something was cut.
- **`THOR message`** for everything else Aurora logs (start-up, rule loading, statistics, warnings). The former log fields are in `fields`.

`meta` holds `time`, `level`, `module` (`Sigma`, `IOC`, `Tamper` or `Aurora`), `scan_id` (one per run of Aurora), `event_id` (a UUID) and `hostname`. An alert has the same `event_id` in every output, so the copies on standard output, in the log file and at a TCP or UDP target can be matched up.

### Score and level

Sigma rules have a level, not a score, so each level gets the lowest score that Aurora's IOC levels already map to it. `meta.level` follows the score with THOR's default thresholds.

| Sigma level | `score` | `meta.level` |
|---|---|---|
| critical | 90 | Alert |
| high | 75 | Alert |
| medium | 60 | Warning |
| low | 40 | Notice |
| informational | 20 | Info |

An IOC match uses its own score from the IOC file with the same thresholds: 75 and up is `Alert`, 60 and up `Warning`, 40 and up `Notice`, anything lower `Info`. For a Sigma rule with an unknown level the score is 20. A tamper alert is scored from its `tamper_severity` like a Sigma rule of that level; an unknown severity counts as high.

### Subjects

The subject types of the THOR log are fixed, so each Aurora event source uses the closest one.

| Aurora event | `subject.type` | Notes |
|---|---|---|
| Process creation | `process` | Image, command line, user, parent, session (`LogonId`). `created` is the event time. `CurrentDirectory` has no place in a process and is left out. |
| Network connection | `process` | The process with one entry in `connections`; its `status` is `SYN_SENT` for an outbound connection (`Initiated` is true) and `ESTABLISHED` for an inbound one. `ip` and `port` are always the local end and `remote_ip` and `remote_port` the other one; for an inbound connection the local end is `DestinationIp` and `DestinationPort`, because Aurora puts the client in `SourceIp`, as Sysmon does. `DestinationHostname` has no place, so a Domain IOC match carries the host name only in `matched`. |
| File creation | `file` | The creating process is the file's `ancestors` entry. |
| BPF program load | `eBPF program` | The loading process is the `ancestors` entry. |
| auditd-style record | `audit log entry` | Every field of the record is in `entry`. |
| Syslog line | `log line` | Only the line itself; `program`, `pid` and the other parsed fields have no place. |
| Tamper alert | `audit log entry` | `tamper_kind`, `tamper_severity` and the alert's own fields, such as the actor's pid and command line. |

Only a process creation event happens when its process starts. For a connection, a file or a BPF event the process's `created` is the zero time (`0001-01-01T00:00:00Z`), meaning unknown. A process whose executable is not known (one that has already exited) has an `image` with an empty `path`.

### Reasons

A Sigma match has one reason for each detection item of the rule that matched (such as `selection_files` or `selection_chage`); the item is named in the reason's `summary`. A reason's `signature` carries the rule: `rule_name`, `id`, `author`, `description`, `date` (the rule's modified date), `tags`, `reference`, `false_positives`, `score`, `kind` (`Sigma Rule`, `Filename IOC` or `Domain IOC`) and `origin` (`custom`, because rules and IOC files are supplied by the user). A tamper alert's reason has the `kind` `Internal Heuristic` and the `origin` `internal`.

`matched` lists the event values that satisfied the item. When the rule looks for a plain token, `data` is that token, `offset` its byte offset in the value and `context` the value around it; otherwise `data` is the whole value. The token is found anywhere in the value, also past the first 256 characters. `field` is a JSON pointer into the subject, for example `/command` or `/entry/name`. It is left out for an event field that the subject type has no place for.

Secrets in matched values and subjects are redacted the same way as in the `aurora` format. At most 10 reasons, with 30 matched strings each and values and contexts up to 256 characters, are written. `reason_count` holds the real total, and an entry in `issues` with the category `truncated` marks anything that was cut.

### Not in this format yet

- **Events from a real auditd log** (`--audit-mode auditd`) also use the `audit log entry` subject, like the records Aurora builds itself.

### Aurora layout (`--json-format aurora`)

A complete Sigma alert in the layout that Aurora wrote before THOR v3 became the default:

```json
{
  "level": "low",
  "message": "Sigma match",
  "sigma_rule": "e2072cab-8c9a-459b-b63c-40ae79e27031",
  "sigma_title": "Decode Base64 Encoded Text",
  "sigma_tags": ["attack.stealth", "attack.t1027"],
  "sigma_match_fields": ["CommandLine", "Image"],
  "sigma_match_details": {
    "CommandLine": ["-d"],
    "Image": ["/base64"]
  },
  "sigma_match_strings": ["'-d' in CommandLine", "'/base64' in Image"],
  "sigma_match_selections": ["selection"],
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

- **`level`** is the rule's level: `informational`, `low`, `medium`, `high` or `critical`. IOC and tamper alerts use the same scale. Aurora's own status lines keep `info`, `warning` and `error`.
- **`timestamp`** is when the event happened.
- **`sigma_*`** fields say which rule matched and why.
- **`sigma_match_selections`** names the detection items of the rule that matched (for example `selection_files`). Items under `not` are never listed.
- **`rule_*`** fields carry the rule's metadata.
- **All other fields** come from the event. An event field whose name collides with an alert field, or is `timestamp`, `level` or `message`, gets an `event_` prefix. A syslog line's text, for example, is in `event_message`.
- **Secrets** in command lines (passwords, tokens) are redacted.

In text output the level is the word after the timestamp (`LOW Sigma match ...`). In syslog output it sets the severity:

| Level | Syslog severity |
|---|---|
| critical | 2 (crit) |
| high | 3 (err) |
| medium | 4 (warning) |
| low | 5 (notice) |
| informational | 6 (info) |

Other alert types:

- **IOC alerts** have `"message": "IOC match"` and the fields `ioc_type`, `ioc_field`, `ioc_value`, `ioc_score` and `ioc_level`. See [Detection](detection.md#ioc-matching).
- **Tamper alerts** have `alert_type=tamper`, `tamper_kind`, `tamper_severity` and the actor's pid, executable and command line. See [Anti-tamper](anti-tamper.md).
