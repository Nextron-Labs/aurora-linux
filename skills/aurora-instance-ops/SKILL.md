---
name: aurora-instance-ops
description: Install, run, tune, and maintain Aurora for Linux instances, including systemd service deployment, signature updates, noisy-process reduction, and pprof-based memory/CPU troubleshooting.
---

# Aurora Instance Ops

Use this skill when the user asks to install Aurora, run it as a service, tune noisy detections, or investigate performance/memory issues.

## Preconditions

- Target OS is Linux with `systemd`.
- Root access is available (`sudo`).
- Repo is available or Aurora package already exists under `/opt/aurora-linux`.
- For source builds on Linux, `go` (1.25+), `make`, `bpftool`, and `clang` are required.
- Kernel 5.8+ with BTF (`/sys/kernel/btf/vmlinux`). Aurora logs at startup which monitor variant it uses (security hooks or syscall tracepoint fallback).

## Standard Workflow

1. Build binaries (source checkout path):
```bash
make build
```

2. Install service and default runtime layout.
From source checkout:
```bash
sudo ./scripts/install-service.sh \
  --aurora-binary ./aurora \
  --aurora-util-binary ./aurora-util
```
From an extracted release package (`aurora-linux-vX.Y.Z-linux-<arch>.tar.gz`):
```bash
cd aurora-linux-vX.Y.Z-linux-<arch>
sudo ./scripts/install-service.sh
# Offline hosts: use the bundled rules instead of downloading
sudo ./scripts/install-service.sh --skip-signature-update
```
An existing `/opt/aurora-linux/config/aurora.env` is kept (new defaults go to `aurora.env.new`) unless `--force-env` is given.

3. Validate service health:
```bash
sudo systemctl status aurora --no-pager
sudo journalctl -u aurora -n 100 --no-pager
```

4. Validate logfile output:
```bash
sudo tail -n 50 /var/log/aurora-linux/aurora.log
```
If JSON output is enabled:
```bash
sudo tail -f /var/log/aurora-linux/aurora.log | jq .
```

5. Verify rules directory and updater:
```bash
sudo /opt/aurora-linux/aurora-util update-signatures
sudo systemctl restart aurora
sudo journalctl -u aurora -n 100 --no-pager | grep -E 'Sigma rules loaded|not active|excluded'
```
The `Sigma rules loaded` line shows how many rules loaded; about 6% of the SigmaHQ Linux rules fail to load in Aurora's Sigma engine (counted as `failed`/`unsupported`). Syslog rules are excluded unless `--syslog-log` or `--syslog-journal` is set.

## Runtime Config Pattern

Primary config file: `/opt/aurora-linux/config/aurora.env`.

Do not edit `/etc/systemd/system/aurora.service` unless the user explicitly asks. Prefer setting flags via `AURORA_EXTRA_ARGS`, then restart:
```bash
sudo systemctl restart aurora
sudo systemctl status aurora --no-pager
```

Common `AURORA_EXTRA_ARGS` examples:
- `--stats-interval 30`
- `--min-level medium`
- `--throttle-rate 0.5 --throttle-burst 3`
- `--process-exclude /usr/bin/some-noisy-binary`
- `--syslog-log /var/log/auth.log` (enables the SigmaHQ `linux/builtin` rules; repeatable) or `--syslog-journal`
- `--tamper-protection enforce` (only after testing: it blocks other tracing eBPF tools such as bpftrace or Falco)

## Noisy Detection Tuning Playbook

Apply these in order, from safest to most aggressive:

1. Reduce volume without dropping categories:
- Increase threshold: `--min-level medium`
- Tighten duplicate suppression: lower `--throttle-rate`, tune `--throttle-burst`

2. Identify the noisiest rules and processes from logs (JSON output):
```bash
sudo tail -n 5000 /var/log/aurora-linux/aurora.log \
  | jq -r 'select(.message == "Sigma match") | .rule_title' \
  | sort | uniq -c | sort -nr | head -20
sudo tail -n 5000 /var/log/aurora-linux/aurora.log \
  | jq -r 'select(.message == "Sigma match") | (.Image // .exe // empty)' \
  | sort | uniq -c | sort -nr | head -30
```
Sysmon-style events carry `Image`; auditd-compatible records carry `exe`.

3. Use `--process-exclude` only if still needed.
- It is a case-insensitive substring match across `Image`, `CommandLine`, `ParentImage`, and `ParentCommandLine`, and takes a single value.
- It does not filter auditd-compatible records (`exe`, `proctitle`) or syslog lines.
- Keep the filter narrow (prefer full path or specific command fragment).
- Re-check detections after each change to avoid blind spots.

4. Restart and verify:
```bash
sudo systemctl restart aurora
sudo journalctl -u aurora -n 80 --no-pager
```

## Memory/Leak Triage (pprof)

When Aurora shows sustained memory growth:

1. Look at the trend first: `cpu_pct`, `rss_bytes`, `heap_bytes`, `bpf_map_bytes` and `cgroup_bytes` in the statistics lines:
```bash
sudo journalctl -u aurora -o cat --no-pager | grep "Processing statistics"
```

2. Capture profiles from the running service (no restart, no flags needed):
```bash
sudo /opt/aurora-linux/aurora-util collect-profile \
  --output-dir /var/tmp/aurora-profiles \
  --cpu-seconds 30 \
  --allocs
```

3. To compare growth under representative load, collect at intervals in the background. This also writes `aurora-stats-<timestamp>.csv` (CPU, memory, events over time) and `aurora-ebpf-<timestamp>.csv` (CPU time per eBPF program):
```bash
sudo systemd-run --unit aurora-profile /opt/aurora-linux/aurora-util collect-profile \
  --interval 10m --duration 24h --output-dir /var/tmp/aurora-profiles
```

4. Analyze with Go pprof tools:
```bash
# Files are named aurora-cpu-<N>s-<timestamp>.pprof, aurora-heap-<timestamp>.pprof, aurora-allocs-<timestamp>.pprof
go tool pprof -top /var/tmp/aurora-profiles/aurora-heap-<timestamp>.pprof
go tool pprof -top -base /var/tmp/aurora-profiles/aurora-heap-<earlier>.pprof /var/tmp/aurora-profiles/aurora-heap-<later>.pprof
go tool pprof -http=:0 /var/tmp/aurora-profiles/aurora-heap-<later>.pprof
```

5. If one allocation path dominates growth, report function/package hotspots and recommend the smallest safe mitigation first (rule level tuning, throttle changes, temporary process exclude).

## Scheduled Maintenance

Install recurring maintenance (signature refresh; the service is restarted only when something new was installed, and rolled back if it does not keep running):
```bash
sudo ./scripts/install-maintenance-cron.sh --schedule "17 3 * * *"
```

Also upgrade the `aurora` binary on every run of the job when requested (`upgrade-aurora` replaces only `/opt/aurora-linux/aurora`):
```bash
sudo ./scripts/install-maintenance-cron.sh \
  --schedule "17 3 * * *" \
  --enable-binary-upgrade
```
For a weekly upgrade on a nightly job, add a second cron line with `AURORA_MAINT_UPGRADE_BINARY=1` instead (see `/opt/aurora-linux/deploy/templates/aurora-maintenance.cron.example`).

Expected artifacts:
- `/etc/cron.d/aurora-maintenance`
- `/opt/aurora-linux/bin/aurora-maintenance.sh`
- `/var/log/aurora-linux/maintenance.log`
- `/opt/aurora-linux/backup/` (previous rules and binaries; `aurora-util update-signatures --rollback` / `upgrade-aurora --rollback` restore them)

## Quick Troubleshooting Checks

- Service flaps on startup:
  - Check `journalctl -u aurora -n 120 --no-pager`.
  - Confirm `AURORA_RULES_DIR` exists and contains loadable Linux rules.
- No output with `--no-stdout`:
  - Ensure at least one sink is set (`--logfile`, `--tcp-target`, or `--udp-target`).
- Logfile startup failure:
  - Verify parent directory exists and permissions allow Aurora to open a regular file.
- `collect-profile` can't connect:
  - It needs root and a running Aurora that has the socket `/run/aurora-linux/pprof.sock` (missing with `--pprof-socket off`, or if Aurora doesn't run as a systemd service).
- pprof bind error:
  - `--pprof-listen` must be loopback (`localhost`, `127.0.0.1`, or `::1`) and free port.
- Tamper alerts (`alert_type=tamper`):
  - Expected when an admin kills, signals or debugs Aurora, or loads other tracing eBPF tools. Stop and restart it with `systemctl`; a `kill -9` raises `unclean-previous-exit` on the next start.
  - The canary self-test runs a helper every 30 s (exec, file in the temp directory, `sysinfo`, connect to `127.0.0.1:9`); other monitoring tools may see it.
  - Repeated canary failures make Aurora exit so systemd restarts it; check `journalctl -u aurora` for the failing source.

## Agent Behavior Rules

- Prefer install/maintenance scripts over ad-hoc manual steps.
- Make one tuning change at a time and verify impact before stacking more changes.
- Preserve existing user config unless explicitly asked to reset.
- For high-volume environments, suggest log forwarding via `/opt/aurora-linux/deploy/templates/rsyslog-aurora.conf.example`.
