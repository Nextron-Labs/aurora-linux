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
- the systemd unit, the default config and templates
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

1. installs the dependencies: systemd, cron, curl, tar, CA certificates
2. copies Aurora, `aurora-util`, the IOC files and the templates to `/opt/aurora-linux`
3. writes the config to `/opt/aurora-linux/config/aurora.env`, but keeps an existing one (the new defaults go to `aurora.env.new`)
4. installs the Sigma rules to `/opt/aurora-linux/sigma-rules/rules/linux`: from `--rules-source` if given, otherwise the latest SigmaHQ release. If that download is skipped or fails, it keeps the rules already installed or installs the ones bundled with the package
5. installs `/etc/systemd/system/aurora.service`, then enables and starts it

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

Restart the service after a change: `sudo systemctl restart aurora`.

The service restarts Aurora 3 seconds after every exit and has no start limit, so it never stays down on its own. A startup error that persists, such as a bad flag in `AURORA_EXTRA_ARGS`, therefore shows up as a retry every 3 seconds, not as a failed unit: `systemctl status aurora` reports `activating (auto-restart)`, and `journalctl -u aurora` shows the error.

Templates for log forwarding (rsyslog) and cron are installed under `/opt/aurora-linux/deploy/templates/`.

### Manual setup

If you don't want to use the script, from a source checkout:

```bash
sudo mkdir -p /opt/aurora-linux/config /opt/aurora-linux/resources /var/log/aurora-linux
sudo cp aurora aurora-util /opt/aurora-linux/
sudo cp -r resources/iocs /opt/aurora-linux/resources/
sudo cp deploy/aurora.env /opt/aurora-linux/config/aurora.env
sudo /opt/aurora-linux/aurora-util update-signatures
sudo cp deploy/aurora.service /etc/systemd/system/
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
# Rules of the latest SigmaHQ release to /opt/aurora-linux/sigma-rules/rules/linux (the old rules are kept
# as a backup): all of rules/linux, plus the Linux rules from rules-emerging-threats in .../emerging-threats.
sudo /opt/aurora-linux/aurora-util update-signatures

# Only rules/linux
sudo /opt/aurora-linux/aurora-util update-signatures --include-emerging-threats=false

# Latest Aurora binary to /opt/aurora-linux/aurora
sudo /opt/aurora-linux/aurora-util upgrade-aurora

sudo systemctl restart aurora
```

Both commands accept `--version <tag>`, `--dry-run` and `--github-token` (default: the `GITHUB_TOKEN` variable). `upgrade-aurora` replaces only the `aurora` binary, not `aurora-util`, the IOC files or the service files.

`update-signatures` installs the release's source archive, so you get rules of every level, as in the package. Which of them Aurora loads is up to `--min-level`. The default, `medium`, loads the medium, high and critical rules; `--min-level info` loads all of them. `--asset` installs one of the release's packaged archives instead, such as `sigma_core.zip`. SigmaHQ's packaged archives leave out low and informational rules.

## Scheduled maintenance

Install a cron job that updates the rules and restarts the service every night:

```bash
sudo /opt/aurora-linux/scripts/install-maintenance-cron.sh --schedule "17 3 * * *"
```

Add `--enable-binary-upgrade` to also upgrade the `aurora` binary on every run. For a weekly upgrade instead, add a second cron line that sets `AURORA_MAINT_UPGRADE_BINARY=1` (see `deploy/templates/aurora-maintenance.cron.example`).

The job lives in `/etc/cron.d/aurora-maintenance` and runs `/opt/aurora-linux/bin/aurora-maintenance.sh`. It logs to `/var/log/aurora-linux/maintenance.log`.

## Profiling

To investigate CPU or memory use, start Aurora with a local pprof endpoint and collect profiles:

```bash
# Add to AURORA_EXTRA_ARGS, then restart the service
--pprof-listen 127.0.0.1:6060

# CPU (30 s) and heap profiles
sudo /opt/aurora-linux/aurora-util collect-profile --pprof-url http://127.0.0.1:6060 --output-dir /tmp/aurora-profiles
```

`--pprof-listen` only accepts loopback addresses. Remove it when you're done.
