# Installation

- [Release packages](#release-packages)
- [Install as a service](#install-as-a-service)
- [Build from source](#build-from-source)
- [Updates with aurora-util](#updates-with-aurora-util)
- [Scheduled maintenance](#scheduled-maintenance)
- [Profiling](#profiling)

## Release packages

Each [release](https://github.com/Nextron-Labs/aurora-linux/releases) has one package per architecture: `aurora-linux-vX.Y.Z-linux-<arch>.tar.gz` for amd64, arm64 and 386.

A package contains:

- the `aurora` and `aurora-util` binaries
- the bundled IOC files (`resources/iocs/`)
- the systemd unit, the logrotate config, the default config and templates
- the install scripts
- the SigmaHQ Linux rules of the latest SigmaHQ release (`sigma-rules/rules/linux`, SigmaHQ's own layout), with the Linux rules from `rules-emerging-threats` in `sigma-rules/rules/linux/emerging-threats`

Run it in the foreground:

```bash
tar xzf aurora-linux-vX.Y.Z-linux-amd64.tar.gz
cd aurora-linux-vX.Y.Z-linux-amd64
sudo ./aurora --rules ./sigma-rules/rules/linux --json
```

## Install as a service

The install script supports Ubuntu/Debian, RHEL/Fedora and Arch.

```bash
# From an extracted release package
sudo ./scripts/install-service.sh

# Offline: use the bundled rules instead of downloading them
sudo ./scripts/install-service.sh --skip-signature-update

# From a source checkout, after building
sudo ./scripts/install-service.sh --aurora-binary ./aurora --aurora-util-binary ./aurora-util
```

The script:

1. installs the dependencies: systemd, cron, logrotate, curl, tar, CA certificates
2. copies Aurora, `aurora-util`, the IOC files and the templates to `/opt/aurora-linux`, but keeps IOC files you have changed (the new versions go to `<name>.new`)
3. writes the config to `/opt/aurora-linux/config/aurora.env`, but keeps an existing one (the new defaults go to `aurora.env.new`)
4. installs the [log rotation](#log-rotation) to `/etc/logrotate.d/aurora-linux`, but keeps an existing file you have changed
5. installs the Sigma rules to `/opt/aurora-linux/sigma-rules/rules/linux`: from `--rules-source` if given, otherwise the latest SigmaHQ release. If that download is skipped or fails, it keeps the rules already installed or installs the ones bundled with the package
6. installs `/etc/systemd/system/aurora.service`, then enables and starts it

| Option | Effect |
|---|---|
| `--rules-source <dir>` | Copy rules from this folder instead of downloading them |
| `--skip-signature-update` | Don't download rules; keep the installed ones or use the bundled ones |
| `--force-env` | Overwrite an existing `aurora.env` |
| `--skip-deps` | Don't install packages |
| `--disable-service`, `--no-start` | Don't enable or don't start the service |
| `--install-root <dir>` | Install somewhere other than `/opt/aurora-linux` |

### Service configuration

The service reads `/opt/aurora-linux/config/aurora.env`:

| Variable | Default |
|---|---|
| `AURORA_RULES_DIR` | `/opt/aurora-linux/sigma-rules/rules/linux` |
| `AURORA_LOG_FILE` | `/var/log/aurora-linux/aurora.log` |
| `AURORA_OUTPUT_FLAG` | `--json` (empty for text output) |
| `AURORA_EXTRA_ARGS` | Any other flags, e.g. `--min-level high --syslog-log /var/log/auth.log` |
| `GITHUB_TOKEN` | Not set. A GitHub token for `aurora-util`; the [maintenance job](#scheduled-maintenance) reads it from this file |

Restart the service after a change: `sudo systemctl restart aurora`.

The service restarts Aurora 3 seconds after every exit and has no start limit, so it never stays down on its own. A startup error that persists, such as a bad flag in `AURORA_EXTRA_ARGS`, therefore shows up as a retry every 3 seconds, not as a failed unit: `systemctl status aurora` reports `activating (auto-restart)`, and `journalctl -u aurora` shows the error.

The file is readable by every user (mode 0644). If you put a `GITHUB_TOKEN` into it, make it readable by root only: `sudo chmod 600 /opt/aurora-linux/config/aurora.env`.

Templates for log forwarding (rsyslog) and cron are installed under `/opt/aurora-linux/deploy/templates/`.

### Log rotation

logrotate rotates the logs in `/var/log/aurora-linux` once a day and keeps 14 old files, all but the newest compressed. To change that, edit `/etc/logrotate.d/aurora-linux`.

- If you set `AURORA_LOG_FILE` to a file in another folder, change the path in `/etc/logrotate.d/aurora-linux` too.
- Aurora keeps its log file open, so logrotate copies the file and then empties it (`copytruncate`). Without `copytruncate`, Aurora would go on writing to the renamed file. An alert written between the copy and the emptying is missing from the file. Standard output, and so the journal, still has it, as do TCP and UDP targets.
- A log shipper must notice that the file was emptied. rsyslog needs `reopenOnTruncate="on"`, which the template sets.
- `aurora-util upgrade-aurora` doesn't install the rotation. On a host installed with v0.5.0 or older, copy `deploy/aurora.logrotate` from the new package to `/etc/logrotate.d/aurora-linux`.

To test it: `sudo logrotate --force /etc/logrotate.d/aurora-linux`

### Manual setup

If you don't want to use the script, from a source checkout:

```bash
sudo mkdir -p /opt/aurora-linux/config /opt/aurora-linux/resources /var/log/aurora-linux
sudo cp aurora aurora-util /opt/aurora-linux/
sudo cp -r resources/iocs /opt/aurora-linux/resources/
sudo cp deploy/aurora.env /opt/aurora-linux/config/aurora.env
sudo /opt/aurora-linux/aurora-util update-signatures
sudo cp deploy/aurora.service /etc/systemd/system/
sudo cp deploy/aurora.logrotate /etc/logrotate.d/aurora-linux
sudo systemctl daemon-reload
sudo systemctl enable --now aurora
```

`/var/log/aurora-linux` must exist before the service starts.

## Build from source

You need a Linux host with Go 1.25+, clang and bpftool. The BPF programs are compiled against the running kernel's BTF.

```bash
make build    # generates the eBPF bindings if needed, then builds aurora and aurora-util
make test
make vet
```

The same steps by hand:

```bash
mkdir -p lib/provider/ebpf/bpf/headers
bpftool btf dump file /sys/kernel/btf/vmlinux format c > lib/provider/ebpf/bpf/headers/vmlinux.h
go generate ./lib/provider/ebpf/
go build -o aurora ./cmd/aurora/
go build -o aurora-util ./cmd/aurora-util/
```

Notes:

- The generated eBPF bindings are not committed. Generate them on Linux before building or testing.
- On macOS the code compiles against stubs, but the agent can't load its BPF programs.
- `make build BUILDVCS=true` embeds VCS metadata in the binaries.

## Updates with aurora-util

```bash
# Rules of the latest SigmaHQ release to /opt/aurora-linux/sigma-rules/rules/linux: all of rules/linux,
# plus the Linux rules from rules-emerging-threats in .../emerging-threats.
sudo /opt/aurora-linux/aurora-util update-signatures

# Only rules/linux
sudo /opt/aurora-linux/aurora-util update-signatures --include-emerging-threats=false

# Latest Aurora binary to /opt/aurora-linux/aurora
sudo /opt/aurora-linux/aurora-util upgrade-aurora

sudo systemctl restart aurora
```

Both commands accept `--version <tag>`, `--dry-run` and `--github-token` (default: the `GITHUB_TOKEN` variable). `upgrade-aurora` replaces only the `aurora` binary, not `aurora-util`, the IOC files or the service files.

`update-signatures` installs the release's source archive, so you get rules of every level, as in the package. Which of them Aurora loads is up to `--min-level`. The default, `medium`, loads the medium, high and critical rules; `--min-level info` loads all of them. `--asset` installs one of the release's packaged archives instead, such as `sigma_core.zip`. SigmaHQ's packaged archives leave out low and informational rules.

Both commands install nothing if there is nothing new:

- `update-signatures` records the release and a digest of the installed files in `/opt/aurora-linux/sigma-rules/SOURCE.txt` (`SOURCE.txt` next to the rules directory if it is not inside a `sigma-rules` directory). If the release is the one recorded there and the files are unchanged, it does not download anything.
- `upgrade-aurora` compares the release's binary with the installed one.

`--force` installs the release anyway.

Before they replace anything, both commands check the new version: `update-signatures` loads the new rules with Aurora's Sigma loader and refuses them if the loader fails or crashes, or if no rule loads (single rules that fail to load are listed as warnings: Aurora skips them, but with `--strict-rules` it does not start, and the [maintenance job](#scheduled-maintenance) rolls back). `upgrade-aurora` runs the new binary with `--version` and refuses a binary that does not run on this host.

### Backups and rollback

The replaced rules (with their `SOURCE.txt`) and the replaced binary go to `/opt/aurora-linux/backup/`, outside the rules directory, so that `--rules` pointed at a parent directory does not load old rules. Each command keeps the newest 3 backups (`--keep-backups`). `--backup-dir` puts them elsewhere; it must be on the same file system as the rules directory.

`--rollback` restores the newest backup and remembers what it removed: that release is not installed again until you pass `--force`, but a newer release is.

```bash
sudo /opt/aurora-linux/aurora-util update-signatures --rollback
sudo /opt/aurora-linux/aurora-util upgrade-aurora --rollback
sudo systemctl restart aurora
```

`--clear-rejected` forgets the release the last `--rollback` removed, so that the next run installs it again.

With `--detailed-exit-code`, a command that installed nothing (current, or rolled back before) exits with status 3 instead of 0. Errors exit with 1.

## Scheduled maintenance

Install a cron job that updates the rules every night:

```bash
sudo /opt/aurora-linux/scripts/install-maintenance-cron.sh --schedule "17 3 * * *"
```

Add `--enable-binary-upgrade` to also upgrade the `aurora` binary on every run. For a weekly upgrade instead, add a second cron line that sets `AURORA_MAINT_UPGRADE_BINARY=1` (see `deploy/templates/aurora-maintenance.cron.example`).

The job lives in `/etc/cron.d/aurora-maintenance` and runs `/opt/aurora-linux/bin/aurora-maintenance.sh`. It logs to `/var/log/aurora-linux/maintenance.log`. Each run:

1. waits a random delay of up to 30 minutes, so that hosts behind one address don't all query GitHub at the same minute. Then, if another run is active (a second cron line, a manual run), it waits for it to finish
2. reads `GITHUB_TOKEN` from `/opt/aurora-linux/config/aurora.env` (if it is not set already) and passes it to `aurora-util`. Unauthenticated, GitHub allows 60 API requests per hour per address; a run that finds nothing new makes one per command
3. runs `aurora-util update-signatures` and, if enabled, `upgrade-aurora`
4. if neither installed anything, ends without restarting Aurora. It still checks that the service runs, and reports it if it doesn't
5. otherwise restarts the service and checks that it keeps running: still active, with the same main PID and no automatic restart, for 30 seconds. The service has `Type=simple`, so `systemctl restart` and `systemctl is-active` succeed as soon as the process is started, before Aurora has loaded its rules
6. if the service does not keep running, it restores the previous rules and restarts the service; if that doesn't help either, it also restores the previous binary. `aurora-util` does not install the version it rolled back again (see [Backups and rollback](#backups-and-rollback)). If restoring the binary is what helped, the new rules are not blamed: the next run installs them again

The job does not roll back in two cases, because the update is not what failed:

- The service could not be restarted at all. The new version stays installed, and the next run restarts and checks it.
- The service was not running steadily before the update either.

With `RefuseManualStop=yes` in the unit (see [Anti-tamper](anti-tamper.md)), systemd refuses `systemctl restart`. The job then sends Aurora SIGTERM and lets `Restart=always` start it again; Aurora reports that SIGTERM as a medium tamper alert. Without `Restart=always`, the job can't restart Aurora and asks you to.

If a run is interrupted after installing something but before its check (a reboot, the job killed), the next run restarts the service and checks that version, even if nothing new is available.

A run that fails, rolls back or cannot update exits with status 1 and also logs the error to syslog (tag `aurora-maintenance`). Only a successful run logs `maintenance complete`. The lock file that keeps runs apart is `/run/aurora-maintenance.lock`.

| Installer option | Variable | Default |
|---|---|---|
| `--max-delay <seconds>` | `AURORA_MAINT_MAX_DELAY` | 1800 (0 disables the delay) |
| `--settle-seconds <seconds>` | `AURORA_MAINT_SETTLE_SECONDS` | 30 |
| `--keep-backups <n>` | `AURORA_MAINT_KEEP_BACKUPS` | 3 |
| `--enable-binary-upgrade` | `AURORA_MAINT_UPGRADE_BINARY=1` | off |
| | `AURORA_MAINT_RULES_DIR` | `/opt/aurora-linux/sigma-rules/rules/linux` |
| | `AURORA_MAINT_BACKUP_DIR` | `/opt/aurora-linux/backup` |
| | `AURORA_MAINT_ENV_FILE` | `/opt/aurora-linux/config/aurora.env` |

The variables override the installer's settings for one run. To test the job without the delay:

```bash
sudo AURORA_MAINT_MAX_DELAY=0 /opt/aurora-linux/bin/aurora-maintenance.sh
tail -n 30 /var/log/aurora-linux/maintenance.log
```

## Profiling

To investigate Aurora's CPU or memory use, collect profiles from the running service. This needs no restart:

```bash
# CPU profile (30 s) and heap profile
sudo /opt/aurora-linux/aurora-util collect-profile --output-dir /var/tmp/aurora-profiles
```

To see how the use develops, collect them at intervals. This runs in the background for 24 hours:

```bash
sudo systemd-run --unit aurora-profile /opt/aurora-linux/aurora-util collect-profile \
  --interval 10m --duration 24h --output-dir /var/tmp/aurora-profiles
```

`sudo systemctl stop aurora-profile` ends it early, and `journalctl -u aurora-profile` shows its messages. If Aurora restarts in the meantime, the collection carries on with the new process. You get:

| File | Content |
|---|---|
| `aurora-cpu-30s-<time>.pprof`, `aurora-heap-<time>.pprof` | One set of profiles per interval |
| `aurora-stats-<time>.csv` | Aurora's figures over time, one row a minute (or per interval, if that is shorter) |
| `aurora-ebpf-<time>.csv` | Runs and CPU time of each eBPF program, per interval |

Look at a profile with Go's tools. Compare two heap profiles to see what grew in between:

```bash
go tool pprof -http=:0 aurora-cpu-30s-<time>.pprof
go tool pprof -http=:0 -diff_base aurora-heap-<earlier>.pprof aurora-heap-<later>.pprof
```

The columns of `aurora-stats-<time>.csv`. All percentages are shares of one CPU core, like the service's `CPUQuota=`:

| Column | Meaning |
|---|---|
| `time`, `uptime_seconds` | Time of the row, and how long Aurora had been running |
| `cpu_pct` | CPU use of Aurora's process since the previous row |
| `rss_bytes` | Memory of the process in RAM |
| `cgroup_bytes` | Memory of the service as the kernel counts it for `MemoryMax=`: the process, its eBPF maps and cached files |
| `heap_bytes`, `go_bytes` | Memory in Go's heap objects, and all memory Go holds |
| `goroutines`, `gc_cycles` | Running goroutines, garbage collections since the start |
| `events_processed`, `events_lost`, `sigma_matches`, `ioc_matches` | Counts since the start |
| `correlator_size`, `correlator_bytes` | Entries and memory of the parent process cache |
| `bpf_map_bytes` | Memory of Aurora's eBPF maps in the kernel |
| `bpf_cpu_pct` | CPU use of Aurora's eBPF programs since the previous row. They run on behalf of other processes, so `cpu_pct` doesn't include it |

The kernel measures the run time of eBPF programs only on request. `collect-profile --interval` has Aurora turn that on, for all eBPF programs on the host, and it goes off again when the collection ends, however it ends.

### Profiling socket

The profiles come from the Unix socket `/run/aurora-linux/pprof.sock`, which only root can use. Aurora creates it when it runs as a service. Set another path with `--pprof-socket <path>`, or turn it off with `--pprof-socket off`, both in `AURORA_EXTRA_ARGS`.

Without `aurora-util`, use `curl`:

```bash
sudo curl --unix-socket /run/aurora-linux/pprof.sock -o heap.pprof http://aurora/debug/pprof/heap
sudo curl --unix-socket /run/aurora-linux/pprof.sock http://aurora/debug/aurora/stats
```

`--pprof-listen 127.0.0.1:6060` serves the same on a TCP port (loopback addresses only). Every local user can connect to that, so remove it when you're done. `collect-profile` uses it with `--pprof-url http://127.0.0.1:6060`.
