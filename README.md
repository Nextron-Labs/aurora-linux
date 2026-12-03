![Aurora Linux Logo](docs/aurora-logo.png)

# Aurora Linux

Real-time Sigma and IOC detection for Linux, built on eBPF.

Aurora Linux watches processes, files, network connections and the kernel through eBPF. It matches every event against the [SigmaHQ](https://github.com/SigmaHQ/sigma) Linux rules and IOC lists, and writes alerts as text or JSON. One binary, no kernel module, no auditd.

## Highlights

- **Sigma rules in real time.** Runs the SigmaHQ `rules/linux` folder as is: process, file and network rules.
- **auditd rules without auditd.** Aurora builds auditd-style records from eBPF, so the SigmaHQ `linux/auditd` rules work without installing or configuring auditd.
- **File watches that are hard to evade.** Watches follow the file itself, not its path. Symlinks, hard links and respelled paths don't get around them.
- **IOC matching** against bundled filename and C2 lists, or your own.
- **Anti-tamper.** Alerts when someone kills, debugs or blinds Aurora, and can block those attempts.
- **Optional syslog and journald input** for the SigmaHQ `linux/builtin` rules.

## Presentation

The [v0.2.0 slide deck](https://www.figma.com/deck/lsqdpf3UaHrGpB9hTdAEJw) introduces Aurora Linux and how it works.

[![Architecture slide of the Aurora Linux v0.2.0 presentation: eBPF programs in the kernel feed the providers, enrichment, the Sigma engine and the IOC matcher, which send alerts to stdout, a log file or TCP/UDP](docs/aurora-slides.jpg)](https://www.figma.com/deck/lsqdpf3UaHrGpB9hTdAEJw)

## Quick Start

Download a package for your architecture from the [releases page](https://github.com/Nextron-Labs/aurora-linux/releases) and run Aurora in the foreground. The package includes a snapshot of the SigmaHQ Linux rules.

```bash
tar xzf aurora-linux-vX.Y.Z-linux-amd64.tar.gz
cd aurora-linux-vX.Y.Z-linux-amd64
sudo ./aurora --rules ./sigma-rules/rules/linux --json
```

To install it as a systemd service:

```bash
sudo ./scripts/install-service.sh
```

The service runs from `/opt/aurora-linux` and writes alerts to `/var/log/aurora-linux/aurora.log`. See [Installation](docs/installation.md) for building from source, offline installs and updates.

## Requirements

- Linux 5.8 or newer, x86-64 or arm64, built with BTF (`CONFIG_DEBUG_INFO_BTF=y`): check that `/sys/kernel/btf/vmlinux` exists
- Root privileges
- For the service: systemd on Ubuntu/Debian, RHEL/Fedora or Arch

The kernel version alone doesn't tell whether BTF is there; that depends on how the distribution built the kernel. Ubuntu 20.04's 5.8 HWE and 5.10 OEM kernels, for example, have no BTF. Without it no eBPF monitor can load, and Aurora exits at startup with `kernel too old or BTF disabled ... no BTF found`.

Newer kernels get the strongest protection (x86-64 5.17+, arm64 6.0+). On older kernels Aurora falls back to weaker monitoring and logs a warning. See [Kernel support](docs/detection.md#kernel-support), which also lists the tested kernels.

## What It Detects

| Source | Example detections |
|---|---|
| Process creation | Reverse shells, base64 decoding, web shell child processes |
| File creation | Cron persistence, sudoers changes, downloads to `/tmp` |
| Network connections | Reverse shells, malware callback ports |
| BPF program loading | eBPF rootkits |
| auditd-style records | Config tampering, `ld.so.preload`, kernel module loading, disabled firewalls |
| Syslog and journald (optional) | SSH and FTP errors, crontab changes, shell history tricks |

Each source and its fields are described in [Detection](docs/detection.md).

## Example Alert

JSON output (`--json`) follows the [THOR JSON log format 3.0.0](https://github.com/NextronSystems/jsonlog), so Aurora and THOR logs share one structure. Abridged output for the SigmaHQ rule "Decode Base64 Encoded Text":

```json
{
  "type": "THOR assessment",
  "meta": {
    "time": "2026-11-30T12:00:00.018417Z",
    "level": "Notice",
    "module": "Sigma",
    "scan_id": "S-pSxgCmyvvfs",
    "event_id": "887f812c-4d55-4aec-bc89-75d94d819795",
    "hostname": "web01"
  },
  "message": "Sigma match: Decode Base64 Encoded Text",
  "score": 40,
  "subject": {
    "type": "process",
    "pid": 8421,
    "name": "base64",
    "command": "base64 -d /tmp/encoded_payload.b64",
    "owner": "root",
    "image": {
      "type": "file",
      "path": "/usr/bin/base64"
    },
    "parent_info": {
      "pid": 8400,
      "exe": "/usr/bin/bash",
      "command": "bash"
    }
  },
  "reasons": [
    {
      "type": "reason",
      "summary": "Sigma rule Decode Base64 Encoded Text (selection)",
      "signature": {
        "score": 40,
        "kind": "Sigma Rule",
        "rule_name": "Decode Base64 Encoded Text",
        "id": "e2072cab-8c9a-459b-b63c-40ae79e27031"
      },
      "matched": [
        {
          "data": {
            "data": "-d",
            "encoding": "plain"
          },
          "field": "/command"
        },
        {
          "data": {
            "data": "/base64",
            "encoding": "plain"
          },
          "field": "/image/path"
        }
      ]
    }
  ],
  "reason_count": 1,
  "log_version": "v3.0.0"
}
```

`score` and `meta.level` come from the rule's level, `subject` is the process, and each entry in `reasons` is one detection item of the rule that matched. Full alerts carry the rule's metadata too, see [Alert format](docs/configuration.md#alert-format). The layout that earlier Aurora versions wrote is still available with `--json-format aurora`.

## Configuration

The most common options:

| Flag | What it does |
|---|---|
| `--rules <dir>` | Sigma rule folder, searched recursively (required, repeatable) |
| `--json` | JSON output instead of text |
| `-l, --logfile <path>` | Also write alerts to a file |
| `--tcp-target`, `--udp-target` | Send alerts to a `host:port` |
| `--min-level <level>` | Load only rules at or above this level (default `medium`) |
| `--dry-run` | Check the rules and IOC files, then exit (needs no root) |
| `--syslog-log <file>`, `--syslog-journal` | Add syslog or journald input |
| `--tamper-protection` | `detect` (default), `enforce` or `off` |
| `-c, --config <file>` | Read options from a YAML file |

All flags are listed in [Configuration](docs/configuration.md). The service reads its options from `/opt/aurora-linux/config/aurora.env`.

## Anti-Tamper Protection

Attackers often try to stop or blind security tools first. In the default `detect` mode, Aurora raises an alert when someone:

- sends it a signal, attaches a debugger or changes its cgroup limits
- reaches for its eBPF programs or loads foreign tracing programs
- floods the kernel to make it drop events

Every 30 seconds a self-test checks that each sensor still reports. If Aurora is killed anyway, the next start raises an alert and, for a kill signal, names the sender.

`--tamper-protection enforce` also blocks these actions. It blocks other tracing eBPF tools (bpftrace, Falco, ...) as well, so test it before you roll it out. Details: [Anti-tamper](docs/anti-tamper.md).

## Updates

```bash
sudo /opt/aurora-linux/aurora-util update-signatures   # latest SigmaHQ rules
sudo /opt/aurora-linux/aurora-util upgrade-aurora      # latest Aurora binary
sudo systemctl restart aurora
```

A cron job can do this every night, see [Installation](docs/installation.md#scheduled-maintenance).

## Known Limitations

- The destination hostname of a connection comes from the DNS responses Aurora sees. DNS over TCP, TLS or HTTPS, and DNS in containers with their own network namespace, are not covered ([DNS correlation](docs/detection.md#dns-correlation)).
- Not yet verified: most kernels from 5.8 to 5.16 (Ubuntu 20.04's 5.11, 5.13 and 5.15 work), and long-running operation.

## Documentation

- [Installation](docs/installation.md): packages, building from source, the service, updates
- [Configuration](docs/configuration.md): all flags, the config file, alert format
- [Detection](docs/detection.md): event sources, auditd-style records, IOCs, syslog, kernel support
- [Anti-tamper](docs/anti-tamper.md): what is detected and blocked, and the limits
- [Developer guide](docs/DEVELOPER.md): code structure, design decisions, testing
- [Release notes](docs/releases/)

## Authors

Florian Roth and Pierre-Henri Pezier.

Nextron Systems sponsors this open-source project. Nextron also makes [Aurora](https://www.nextron-systems.com/aurora/), a similar Sigma-based agent for Windows.

## License

GPL-3.0. See [LICENSE](LICENSE).
