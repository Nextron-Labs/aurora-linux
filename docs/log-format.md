# Log format

This is the specification of Aurora's alerts: the fields of every alert type, their meaning and how each output writes them. The JSON layout is also available as a JSON Schema: [alert-schema.json](alert-schema.json).

It applies to v0.5.1 and later. v0.5.0 lacks `CommandLine`, `ParentImage` and `ParentCommandLine` in alerts on file creations, network connections and BPF program loading, `file_type`, and `bpf_prog_id`, `bpf_prog_name` and `bpf_object_id` in some tamper alerts. v0.4.0 also has `sigma_tags`, a copy of `rule_tags`, lacks `event_id` and `event_source` in Sigma alerts, and sends syslog alerts with facility 0 (kernel). Versions before v0.4.0 have `sigma_rule` and `sigma_title` instead of `rule_id` and `rule_title`, and lack `alert_id`, the `agent_*` fields and `sigma_match_selections`.

- [Examples](#examples)
- [General rules](#general-rules)
- [Common fields](#common-fields)
- [Sigma alerts](#sigma-alerts)
- [Event fields](#event-fields): what each `event_id` means
- [Process fields](#process-fields): which fields name the process
- [IOC alerts](#ioc-alerts)
- [Tamper alerts](#tamper-alerts)
- [Outputs](#outputs)
- [Text and syslog format](#text-and-syslog-format)
- [Status messages](#status-messages)
- [Validating against the schema](#validating-against-the-schema)

## Examples

The examples are wrapped for reading. Aurora writes each alert on one line.

### Sigma alert on a process start

```json
{
  "timestamp": "2026-12-27T18:45:25.496204117Z",
  "level": "low",
  "message": "Sigma match",
  "alert_type": "sigma",
  "alert_id": "04e81d8d-51dc-4369-a3ee-1ddcfeec2dfe",
  "agent_run_id": "R-s5ec9a3g81da",
  "agent_hostname": "web01",
  "agent_version": "0.5.3",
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
  "sigma_match_selections": ["selection"],
  "sigma_match_fields": ["CommandLine", "Image"],
  "sigma_match_strings": ["selection: '-d' in CommandLine", "selection: '/base64' in Image"],
  "sigma_match_details": {
    "CommandLine": ["-d"],
    "Image": ["/base64"]
  },
  "event_id": 1,
  "event_source": "LinuxEBPF:ProcessExec",
  "Image": "/usr/bin/base64",
  "CommandLine": "base64 -d /tmp/encoded_payload.b64",
  "CurrentDirectory": "/root",
  "ParentImage": "/usr/bin/bash",
  "ParentCommandLine": "bash",
  "User": "root",
  "LogonId": "0",
  "ProcessId": "8421",
  "ParentProcessId": "8400"
}
```

### Sigma alert on an auditd-style record

Most `rule_*` fields are left out here and in the next example.

```json
{
  "timestamp": "2026-12-27T18:45:25.502694805Z",
  "level": "medium",
  "message": "Sigma match",
  "alert_type": "sigma",
  "alert_id": "9bcca999-f571-4954-94d6-25873355e660",
  "agent_run_id": "R-s5ec9a3g81da",
  "agent_hostname": "web01",
  "agent_version": "0.5.3",
  "rule_id": "f7158a64-6204-4d6d-868a-6e6378b467e0",
  "rule_title": "Suspicious C2 Activities",
  "rule_level": "medium",
  "sigma_match_selections": ["selection"],
  "sigma_match_fields": ["key"],
  "sigma_match_strings": ["selection: 'susp_activity' in key"],
  "sigma_match_details": {"key": ["susp_activity"]},
  "event_id": 200,
  "event_source": "LinuxEBPF:Audit",
  "type": "SYSCALL",
  "SYSCALL": "execve",
  "syscall": "221",
  "arch": "c00000b7",
  "success": "yes",
  "key": "susp_activity",
  "audit_rule": "-w /usr/bin/curl -p x -k susp_activity",
  "exe": "/usr/bin/curl",
  "comm": "curl",
  "CommandLine": "curl -s -m 1 -b [REDACTED] http://127.0.0.1:1/",
  "ParentImage": "/usr/bin/bash",
  "ParentCommandLine": "bash -c curl -s -m 1 -b [REDACTED] http://127.0.0.1:1/; true",
  "pid": "3177",
  "ppid": "3176",
  "auid": "4294967295",
  "uid": "0",
  "gid": "0",
  "euid": "0",
  "egid": "0"
}
```

### Sigma alert on a syslog line

```json
{
  "timestamp": "2026-12-27T18:45:25.547882221Z",
  "level": "medium",
  "message": "Sigma match",
  "alert_type": "sigma",
  "alert_id": "8a197457-8492-47fe-9128-7d4ff5516c17",
  "agent_run_id": "R-s5ec9a3g81da",
  "agent_hostname": "web01",
  "agent_version": "0.5.3",
  "rule_id": "e76b413a-83d0-4b94-8e4c-85db4a5b8bdc",
  "rule_title": "Suspicious OpenSSH Daemon Error",
  "rule_level": "medium",
  "sigma_match_selections": ["keywords"],
  "event_id": 300,
  "event_source": "LinuxSyslog:Syslog",
  "event_message": "error: Corrupted MAC on input. [preauth]",
  "raw": "Dec 27 18:45:25 web01 sshd[812]: error: Corrupted MAC on input. [preauth]",
  "program": "sshd",
  "pid": "812",
  "hostname": "web01",
  "facility": "",
  "severity": "",
  "log_source": "file:/var/log/auth.log"
}
```

### IOC alert

```json
{
  "timestamp": "2026-12-27T18:45:25.523419013Z",
  "level": "high",
  "message": "IOC match",
  "alert_type": "ioc",
  "alert_id": "f70a8b74-4e2d-4cf5-a77e-a350e02d2612",
  "agent_run_id": "R-s5ec9a3g81da",
  "agent_hostname": "web01",
  "agent_version": "0.5.3",
  "ioc_type": "c2",
  "ioc_field": "DestinationIp",
  "ioc_value": "203.0.113.7",
  "ioc_indicator": "203.0.113.7",
  "ioc_score": 75,
  "ioc_level": "high",
  "ioc_source": "c2-iocs.txt",
  "event_provider": "LinuxEBPF",
  "event_id": 3,
  "event_source": "LinuxEBPF:NetConnect",
  "event_process": 3179,
  "event_time": "2026-12-27T18:45:25.523419013Z",
  "Image": "/usr/bin/nc.openbsd",
  "User": "root",
  "ProcessId": "3179",
  "Protocol": "tcp",
  "Initiated": "true",
  "SourceIp": "192.0.2.10",
  "SourcePort": "0",
  "DestinationIp": "203.0.113.7",
  "DestinationPort": "4444",
  "DestinationHostname": "",
  "CommandLine": "nc 203.0.113.7 4444",
  "ParentImage": "/usr/bin/bash",
  "ParentCommandLine": "bash"
}
```

### Tamper alert

```json
{
  "timestamp": "2026-12-27T18:45:28.529002875Z",
  "level": "critical",
  "message": "Aurora tamper alert: bash (pid 3134) attempted to send SIGINT to Aurora",
  "alert_type": "tamper",
  "alert_id": "df584e41-fccc-422d-b6f1-9863077501d7",
  "agent_run_id": "R-s5ec9a3g81da",
  "agent_hostname": "web01",
  "agent_version": "0.5.3",
  "tamper_kind": "signal",
  "tamper_severity": "critical",
  "signal": "SIGINT",
  "actor_pid": "3134",
  "actor_uid": "0",
  "actor_comm": "bash",
  "actor_exe": "/usr/bin/bash",
  "actor_cmdline": "bash ./stop.sh",
  "aurora_pid": "3144",
  "blocked": "false"
}
```

## General rules

- **One line per alert.** JSON output has one object per line (NDJSON), in UTF-8. The order of the fields has no meaning. After a full disk, the log file can contain an incomplete line, so skip lines that aren't valid JSON.
- **Flat.** Only `sigma_match_details` is nested.
- **Types.** Event fields are strings, including numbers and `"true"`/`"false"`. The exceptions are `event_id`, `event_process`, `ioc_score` and `ioc_line`, which are numbers, and the lists named below.
- **Missing or empty.** A field that doesn't apply is left out. An empty string means that Aurora couldn't determine the value.
- **Name collisions.** An event field gets the prefix `event_` if an alert field already has its name. The text of a syslog line is therefore in `event_message`, because `message` belongs to the alert.
- **Secrets** in command lines (passwords, tokens, cookies) are replaced with `[REDACTED]`. Aurora recognizes them by their form. It can miss a secret in a form it doesn't know, and sometimes it replaces something harmless, for example the group in `docker run -u 1000:1000`.
- **Escaping.** `&`, `<` and `>` appear as `\u0026`, `\u003c` and `\u003e` in JSON. Parse the line before you search in a value.
- **New fields** can appear in any version, so ignore fields you don't know. Removed or renamed fields are listed in the [release notes](releases/). There is no separate format version; use `agent_version`.

## Common fields

Every alert has these fields:

| Field | Type | Content |
|---|---|---|
| `timestamp` | string | When the event happened, in RFC 3339 with up to nanoseconds. It has the host's UTC offset, for example `2026-12-27T19:45:45.670363716+01:00`. |
| `level` | string | How severe the alert is: `informational`, `low`, `medium`, `high` or `critical`. See [Levels](#levels). |
| `message` | string | `Sigma match`, `IOC match`, or `Aurora tamper alert: ` and a description |
| `alert_type` | string | `sigma`, `ioc` or `tamper` |
| `alert_id` | string | UUID of this alert. It is the same in every output, so copies of one alert can be matched up. |
| `agent_run_id` | string | `R-` and 12 characters, new on every start of Aurora |
| `agent_hostname` | string | The host's name |
| `agent_version` | string | Aurora's version |

### Levels

Use `level` to filter and sort alerts: it is in every alert and has the same five values everywhere. Each alert type also has a field that says where the level comes from:

| Alert | Field | Compared with `level` |
|---|---|---|
| Sigma | `rule_level` | The level as the rule writes it. If it is missing or unknown, `level` is `medium`. |
| IOC | `ioc_level` | The same. It follows from `ioc_score`, see [Detection](detection.md#ioc-matching). |
| Tamper | `tamper_severity` | The same |

## Sigma alerts

| Field | Type | Content |
|---|---|---|
| `rule_id`, `rule_title` | string | The rule that matched. Always present. |
| `rule_level`, `rule_status`, `rule_author`, `rule_description`, `rule_date`, `rule_modified` | string | From the rule. Left out if the rule doesn't have them. |
| `rule_tags`, `rule_references`, `rule_falsepositives` | list of strings | From the rule. Left out if the rule doesn't have them. |
| `rule_path` | string | The rule's file |
| `sigma_match_selections` | list of strings | The rule's detection items that matched, for example `selection_img` |
| `sigma_match_fields` | list of strings | The event fields that matched |
| `sigma_match_strings` | list of strings | One entry per matched pattern: `<detection item>: '<pattern>' in <field>` |
| `sigma_match_details` | object | The matched patterns by field |

A keyword list has no field. If only keywords matched, `sigma_match_selections` is the only `sigma_match_*` field.

The other fields describe the event, see the next section.

## Event fields

Every Sigma and IOC alert has these two fields, which say what kind of event matched:

| Field | Type | Content |
|---|---|---|
| `event_id` | number | The kind of event, see the next table |
| `event_source` | string | Where the event comes from |

The alert also carries all fields of the event itself. The names follow what the Sigma rules for that event use.

| Event | `event_id` | `event_source` | Fields |
|---|---|---|---|
| Process start | 1 | `LinuxEBPF:ProcessExec` | `Image`, `CommandLine`, `CurrentDirectory`, `ParentImage`, `ParentCommandLine`, `User`, `LogonId` (login uid), `ProcessId`, `ParentProcessId`, `CommandLineTruncated` (only if the command line was cut) |
| File creation | 11 | `LinuxEBPF:FileCreate` | `TargetFilename`, `Image`, `User`, `ProcessId`, `FileFlags` (the open's `O_*` flags as a decimal number) |
| Network connection | 3 | `LinuxEBPF:NetConnect` | `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `DestinationHostname`, `Protocol` (`tcp`), `Initiated` (`true` for outbound), `Image`, `User`, `ProcessId` |
| BPF program loading | 100 | `LinuxEBPF:BpfEvent` | `BpfCommand`, `BpfProgramType`, `BpfProgramId`, `BpfProgramName`, `Image`, `User`, `ProcessId` |
| auditd-style record | 200 | `LinuxEBPF:Audit` | See below |
| Record from a real auditd log | 0 | `LinuxAudit:Auditd` | The fields of that log |
| Syslog line | 300 | `LinuxSyslog:Syslog` | `event_message` (the text), `raw` (the whole line), `program`, `pid`, `hostname`, `facility`, `severity`, `log_source` |

`SourcePort` is `0` for an outbound connection whose port the kernel hasn't chosen yet.

Alerts on file creations, network connections and BPF program loading also have `CommandLine`, `ParentImage` and `ParentCommandLine`, which rules and IOCs can't match on. See [Detection](detection.md#the-process-behind-an-alert).

### auditd-style records

The fields are named as in auditd's own log. `type` is the record type.

| Record | Fields |
|---|---|
| All | `type`, `arch`, `syscall` (number), `SYSCALL` (name), `success`, `pid`, `ppid`, `auid`, `uid`, `gid`, `euid`, `egid`, `comm`, `exe`, and `key` if a watch or rule set one |
| `SYSCALL` | `a0` to `a3` (hexadecimal) for some system calls; `daddr`, `dport`, `saddr` for `connect` |
| `EXECVE` | `argc`, `a0`, `a1`, ... (the arguments), `proctitle` (the whole command line) |
| `PATH` | `item`, `name`, `nametype` (`NORMAL`, `CREATE` or `DELETE`), `resolved_name` (the path the process used, if it differs from the watched `name`) |
| `SERVICE_STOP` | `unit`, `res` |
| `ADD_USER` | `acct`, `res` |

Alerts on these records also have `CommandLine`, `ParentImage`, `ParentCommandLine` and `audit_rule`, and on a `mknod` call the `name` and `file_type` of the file it creates. Rules can't match on these. See [Detection](detection.md#the-process-behind-an-alert).

Records read from a real auditd log (`--audit-mode auditd`) don't have these added fields.

## Process fields

The event decides which fields name the process, because Sigma rules expect the names of the log they were written for:

| | Process start, file, network, BPF (`event_id` 1, 3, 11, 100) | auditd-style record (200) | Real auditd log (0) | Syslog (300) | Tamper alert |
|---|---|---|---|---|---|
| Program | `Image` | `exe` | `exe` | `program` (as the line gives it) | `actor_exe` |
| Command line | `CommandLine` | `CommandLine` | | | `actor_cmdline` |
| Pid | `ProcessId` | `pid` | `pid` | `pid` | `actor_pid` |
| User | `User` (name) | `uid` (number) | `uid` | | `actor_uid` (number) |
| Process name | | `comm` | `comm` | | `actor_comm` |
| Parent | `ParentImage`, `ParentCommandLine` | `ParentImage`, `ParentCommandLine`, `ppid` | `ppid` | | |

- `ParentProcessId` is only in process start events.
- IOC alerts also have the pid as a number in `event_process`. It is `0` if no process is known.
- Some inbound connections have no process, see [Detection](detection.md#network-connections).

## IOC alerts

| Field | Type | Content |
|---|---|---|
| `ioc_type` | string | `filename` or `c2` |
| `ioc_field`, `ioc_value` | string | The event field that matched, and its value |
| `ioc_score` | number | The IOC's score |
| `ioc_level` | string | Same as `level`. How the score maps to it: [Detection](detection.md#ioc-matching). |
| `ioc_source` | string | Name of the IOC file |
| `ioc_regex`, `ioc_line` | string, number | Filename IOCs: the pattern and its line in the file |
| `ioc_false_positive_regex` | string | Filename IOCs: the entry's exclusion, if it has one |
| `ioc_indicator` | string | C2 IOCs: the IP address or domain |
| `event_provider` | string | The first part of `event_source`, for example `LinuxEBPF` |
| `event_process` | number | The process's pid, `0` if unknown |
| `event_time` | string | Same time as `timestamp`, in UTC |

`event_id`, `event_source` and the event's own fields are described in [Event fields](#event-fields).

## Tamper alerts

`tamper_kind` is the kind of alert. `tamper_severity` is the same as `level`. What Aurora detects is described in [Anti-tamper](anti-tamper.md). All other fields are strings and depend on the kind:

| `tamper_kind` | Fields |
|---|---|
| `signal` | Actor fields, `signal` |
| `ptrace`, `process-memory-read`, `process-memory-write`, `fd-theft` | Actor fields |
| `scheduling` | Actor fields, `changed` |
| `control-file-write` | Actor fields, `path` |
| `bpf-management` | Actor fields, `bpf_cmd`, `bpf_object_id`. With the [tracepoint fallback](detection.md#kernel-support), the ID is missing if the call doesn't name one. |
| `bpf-program-load` | Actor fields, `bpf_cmd`, `bpf_prog_type`, `bpf_prog_id`, `bpf_prog_name`. Without the last two if the load was blocked or Aurora uses the [tracepoint fallback](detection.md#kernel-support). |
| `bpf-program-attach` | Actor fields, `bpf_cmd` |
| `foreign-bpf-tracing`, `foreign-bpf-dangerous` | `bpf_prog_id`, `bpf_prog_name`, `bpf_prog_type`, `bpf_prog_tag`, `bpf_loaded_by_uid`, `bpf_loaded_at` (UTC), `bpf_dangerous_helpers` (dangerous only) |
| `event-loss` | `events_lost`, `events_lost_total` |
| `blind-source` | `event_source`, `consecutive_failures` |
| `pipeline-lag` | `event_sources` |
| `canary-inconclusive` | `event_sources`, `reason`, `consecutive_rounds` |
| `previous-self-restart` | `previous_pid`, `reason` |
| `unclean-previous-exit` | `previous_pid`. If the sender of the fatal signal is known: `signal`, `killed_at` (UTC), `actor_pid`, `actor_uid`, `actor_comm` |

The actor fields describe the process that did it:

| Field | Content |
|---|---|
| `actor_pid`, `actor_uid`, `actor_comm` | Its pid, user ID and process name |
| `actor_exe`, `actor_cmdline` | Its executable and command line. Missing or empty if the process had already exited. |
| `aurora_pid` | Aurora's pid |
| `blocked` | `true` if `enforce` mode denied the attempt |

Aurora limits how often tamper alerts are raised. Two fields say what an alert stands for:

| Field | Content |
|---|---|
| `repeated_events_folded` | Number of repeated events that were left out before this alert |
| `alerts_dropped_by_rate_limit` | Number of alerts that the rate limit dropped before this one. Critical alerts are never dropped. |

## Outputs

| Output | Format |
|---|---|
| Standard output | Text, or JSON with `--json` |
| Log file (`--logfile`) | Syslog, or JSON with `--json`. `--logfile-format` overrides it. |
| TCP and UDP (`--tcp-target`, `--udp-target`) | Same, with `--tcp-format` and `--udp-format`. Over TCP every alert ends with a line break, over UDP each alert is one datagram, and an alert too large for one is dropped. |

These outputs contain alerts only. [Status messages](#status-messages) go to standard error.

## Text and syslog format

Both formats have the same fields as JSON, but are made for reading. Use JSON if a program processes the alerts.

Text:

```text
2026-12-27T18:45:25Z LOW Sigma match FileFlags="133441" Image="/usr/bin/touch" ... rule_title="New Cron File Created" sigma_match_selections=[selection_cron_dirs]
```

Syslog (RFC 5424 header, facility `user`, application name `aurora`):

```text
<13>1 2026-12-27T18:45:25Z web01 aurora - - - Sigma match FileFlags="133441" Image="/usr/bin/touch" ... rule_title="New Cron File Created" sigma_match_selections=[selection_cron_dirs]
```

- The timestamp has whole seconds.
- Fields are `name=value` pairs, sorted by name. Strings are quoted and escaped, except the `level` in syslog output.
- Lists are written as `[a b]`, without quotes or escaping, so their entries can't always be told apart.

The level is the word after the timestamp in text output. In syslog output it sets the severity:

| Level | Syslog severity | `<PRI>` |
|---|---|---|
| critical | 2 (crit) | `<10>` |
| high | 3 (err) | `<11>` |
| medium | 4 (warning) | `<12>` |
| low | 5 (notice) | `<13>` |
| informational | 6 (info) | `<14>` |

## Status messages

Aurora's own messages (start, configuration, statistics, warnings) go to standard error, as text or, with `--json`, as JSON:

```text
{"level":"info","message":"Aurora Linux detection agent stopped","timestamp":"2026-12-27T18:45:32.104187312Z"}
```

They have `timestamp`, `level` (`debug`, `info`, `warning`, `error` or `fatal`), `message` and further fields that are not specified here. They never have `alert_type`, which tells them apart from alerts where both end up in one place, such as the systemd journal. The `Configuration` message at startup has the `agent_run_id` of the alerts that follow.

## Validating against the schema

[alert-schema.json](alert-schema.json) is a JSON Schema (draft 2020-12) for one alert. Aurora's tests check its Sigma, IOC and tamper alerts against it. To check a log file with Python's `jsonschema` package:

```python
import json, jsonschema

schema = json.load(open("alert-schema.json"))
validator = jsonschema.Draft202012Validator(schema)
for line in open("aurora.log"):
    validator.validate(json.loads(line))
```
