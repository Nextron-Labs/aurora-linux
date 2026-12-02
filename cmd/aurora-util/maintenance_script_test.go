package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The maintenance job that scripts/install-maintenance-cron.sh installs acts
// on aurora-util's exit status (exitUnchanged means nothing was installed).
// These tests run the job with a fake aurora-util and a fake systemctl.

const fakeSystemctl = `#!/usr/bin/env bash
# Fake systemctl. Restart number N is healthy unless $FAKE/crash.N exists;
# then every "show" call reports one more automatic restart.
set -euo pipefail
echo "systemctl $*" >>"$FAKE/calls"
n=$(cat "$FAKE/restarts" 2>/dev/null || echo 0)
case "$1" in
restart)
	n=$((n + 1))
	echo "$n" >"$FAKE/restarts"
	echo 0 >"$FAKE/shows"
	;;
show)
	shows=$(( $(cat "$FAKE/shows" 2>/dev/null || echo 0) + 1 ))
	echo "$shows" >"$FAKE/shows"
	restarts=0
	if [[ -e "$FAKE/crash.$n" ]]; then restarts=$shows; fi
	case "$3" in
	MainPID) echo $((1000 + n)) ;;
	NRestarts) echo "$restarts" ;;
	ActiveState) echo active ;;
	esac
	;;
esac
`

const fakeUtil = `#!/usr/bin/env bash
# Fake aurora-util: exits with $FAKE/rc.<command>, 3 (nothing to install) by
# default, and 0 for --rollback.
echo "aurora-util $* token=${GITHUB_TOKEN:-}" >>"$FAKE/calls"
if [[ " $* " == *" --rollback "* ]]; then exit 0; fi
exit "$(cat "$FAKE/rc.$1" 2>/dev/null || echo 3)"
`

const fakeLogger = `#!/usr/bin/env bash
echo "logger $*" >>"$FAKE/calls"
`

type maintenanceRun struct {
	t    *testing.T
	root string
	fake string
	env  []string
}

func newMaintenanceRun(t *testing.T) *maintenanceRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	root := t.TempDir()
	fake := filepath.Join(root, "fake")
	bin := filepath.Join(root, "fakebin")
	for _, dir := range []string{fake, bin, filepath.Join(root, "bin"), filepath.Join(root, "config")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec(filepath.Join(bin, "systemctl"), fakeSystemctl)
	writeExec(filepath.Join(bin, "logger"), fakeLogger)
	writeExec(filepath.Join(root, "aurora-util"), fakeUtil)

	installer, err := filepath.Abs(filepath.Join("..", "..", "scripts", "install-maintenance-cron.sh"))
	if err != nil {
		t.Fatal(err)
	}
	render := exec.Command(bash, "-c", `source "$1"; INSTALL_ROOT="$2"; render_maintenance_script`, "bash", installer, root)
	script, err := render.Output()
	if err != nil {
		t.Fatalf("rendering the maintenance job: %v", err)
	}
	writeExec(filepath.Join(root, "bin", "aurora-maintenance.sh"), string(script))

	return &maintenanceRun{
		t:    t,
		root: root,
		fake: fake,
		env: []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			"FAKE=" + fake,
			"GITHUB_TOKEN=",
			"AURORA_MAINT_MAX_DELAY=0",
			"AURORA_MAINT_SETTLE_SECONDS=0",
			"AURORA_MAINT_LOCKFILE=" + filepath.Join(root, "maintenance.lock"),
			"AURORA_MAINT_LOGFILE=" + filepath.Join(root, "maintenance.log"),
		},
	}
}

func (m *maintenanceRun) set(name, content string) {
	m.t.Helper()
	if err := os.WriteFile(filepath.Join(m.fake, name), []byte(content), 0o644); err != nil {
		m.t.Fatal(err)
	}
}

// run runs the job and returns its exit status, the fake commands it called
// and its log.
func (m *maintenanceRun) run(extraEnv ...string) (int, string, string) {
	m.t.Helper()
	cmd := exec.Command(filepath.Join(m.root, "bin", "aurora-maintenance.sh"))
	cmd.Env = append(append([]string{}, m.env...), extraEnv...)
	err := cmd.Run()
	status := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		status = exitErr.ExitCode()
	} else if err != nil {
		m.t.Fatalf("running the maintenance job: %v", err)
	}
	calls, _ := os.ReadFile(filepath.Join(m.fake, "calls"))
	logText, _ := os.ReadFile(filepath.Join(m.root, "maintenance.log"))
	return status, string(calls), string(logText)
}

func countLines(text, substr string) int {
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func TestMaintenanceJobNothingToInstallSkipsRestart(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	status, calls, logText := m.run()
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s", status, logText)
	}
	if strings.Contains(calls, "systemctl restart") {
		t.Fatalf("service restarted although nothing was installed:\n%s", calls)
	}
	if !strings.Contains(calls, "update-signatures --rules-dir "+filepath.Join(m.root, "sigma-rules", "rules", "linux")) ||
		!strings.Contains(calls, "--detailed-exit-code") {
		t.Fatalf("aurora-util not called as expected:\n%s", calls)
	}
	if !strings.Contains(logText, "nothing new to install") {
		t.Fatalf("log:\n%s", logText)
	}
}

func TestMaintenanceJobRestartsAfterUpdate(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	status, calls, logText := m.run()
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s", status, logText)
	}
	if n := countLines(calls, "systemctl restart"); n != 1 {
		t.Fatalf("%d restarts, want 1:\n%s", n, calls)
	}
	if strings.Contains(calls, "--rollback") {
		t.Fatalf("rolled back a healthy update:\n%s", calls)
	}
	if !strings.Contains(logText, "maintenance complete\n") {
		t.Fatalf("log:\n%s", logText)
	}
}

func TestMaintenanceJobRollsBackRulesWhenServiceDoesNotKeepRunning(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	m.set("crash.1", "") // the first restart crash-loops
	status, calls, logText := m.run()
	if status != 1 {
		t.Fatalf("exit status %d, want 1\n%s", status, logText)
	}
	if !strings.Contains(calls, "aurora-util update-signatures --rules-dir") || !strings.Contains(calls, "--rollback") {
		t.Fatalf("rules not rolled back:\n%s", calls)
	}
	if strings.Contains(calls, "upgrade-aurora") {
		t.Fatalf("binary touched although binary upgrades are off:\n%s", calls)
	}
	if n := countLines(calls, "systemctl restart"); n != 2 {
		t.Fatalf("%d restarts, want 2 (update, rollback):\n%s", n, calls)
	}
	if strings.Contains(logText, "maintenance complete") {
		t.Fatalf("failed run reported as complete:\n%s", logText)
	}
	if !strings.Contains(logText, "rolled back the Sigma rules") || !strings.Contains(calls, "logger -t aurora-maintenance") {
		t.Fatalf("rollback not reported:\n%s\n%s", logText, calls)
	}
}

func TestMaintenanceJobRollsBackBinaryWhenRulesRollbackIsNotEnough(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	m.set("rc.upgrade-aurora", "0")
	m.set("crash.1", "") // after the update
	m.set("crash.2", "") // after rolling back the rules
	status, calls, logText := m.run("AURORA_MAINT_UPGRADE_BINARY=1")
	if status != 1 {
		t.Fatalf("exit status %d, want 1\n%s", status, logText)
	}
	// The rules are rolled back first, then the binary.
	var rollbacks []string
	for _, line := range strings.Split(calls, "\n") {
		if strings.Contains(line, "--rollback") {
			rollbacks = append(rollbacks, strings.Fields(line)[1])
		}
	}
	if strings.Join(rollbacks, ",") != "update-signatures,upgrade-aurora" {
		t.Fatalf("rollbacks %v, want the rules, then the binary:\n%s", rollbacks, calls)
	}
	if n := countLines(calls, "systemctl restart"); n != 3 {
		t.Fatalf("%d restarts, want 3:\n%s", n, calls)
	}
	if !strings.Contains(logText, "rolled back the Sigma rules and the aurora binary") {
		t.Fatalf("log:\n%s", logText)
	}
}

func TestMaintenanceJobFailedUpdateIsAFailure(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "1")
	status, calls, logText := m.run()
	if status != 1 {
		t.Fatalf("exit status %d, want 1\n%s", status, logText)
	}
	if strings.Contains(calls, "systemctl restart") {
		t.Fatalf("restarted after a failed update:\n%s", calls)
	}
	if strings.Contains(logText, "maintenance complete") {
		t.Fatalf("failed run reported as complete:\n%s", logText)
	}
}

func TestMaintenanceJobReadsGitHubTokenFromEnvFile(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	envFile := filepath.Join(m.root, "config", "aurora.env")
	// systemd EnvironmentFile syntax: sourcing it would run "--stats-interval".
	content := "AURORA_EXTRA_ARGS=--verbose --stats-interval 30\n" +
		"# GITHUB_TOKEN=commented-out\n" +
		"GITHUB_TOKEN=\"ghp_test123\"\n"
	if err := os.WriteFile(envFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	status, calls, logText := m.run()
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s", status, logText)
	}
	if !strings.Contains(calls, "token=ghp_test123") {
		t.Fatalf("aurora-util did not get the token:\n%s", calls)
	}
	if strings.Contains(logText, "ghp_test123") {
		t.Fatalf("token written to the log:\n%s", logText)
	}
	if strings.Contains(logText, "command not found") {
		t.Fatalf("env file executed:\n%s", logText)
	}
}

func TestMaintenanceJobRandomDelay(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	status, _, logText := m.run("AURORA_MAINT_MAX_DELAY=1")
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s", status, logText)
	}
	if !strings.Contains(logText, "random delay of up to 1s") {
		t.Fatalf("log:\n%s", logText)
	}
	status, _, logText = m.run("AURORA_MAINT_MAX_DELAY=soon")
	if status != 1 || !strings.Contains(logText, "MAX_DELAY must be a number") {
		t.Fatalf("exit status %d for an invalid delay\n%s", status, logText)
	}
}

func TestMaintenanceJobWaitsForARunningJob(t *testing.T) {
	t.Parallel()
	flock, err := exec.LookPath("flock")
	if err != nil {
		t.Skip("flock not found")
	}
	m := newMaintenanceRun(t)
	lock := filepath.Join(m.root, "maintenance.lock")
	// Another run holds the lock for a second: this one waits, it does not
	// skip (a weekly binary upgrade line would be lost).
	holder := exec.Command(flock, lock, "sleep", "1")
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Wait() }()
	for exec.Command(flock, "-n", lock, "true").Run() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	status, calls, logText := m.run()
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s", status, logText)
	}
	if !strings.Contains(logText, "another maintenance run is active; waiting for it") || !strings.Contains(calls, "update-signatures") {
		t.Fatalf("the run did not wait and run:\n%s\n%s", calls, logText)
	}
}

func TestMaintenanceJobWaitsForTheSettlePeriod(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	status, calls, logText := m.run("AURORA_MAINT_SETTLE_SECONDS=2")
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s", status, logText)
	}
	// Two samples, two seconds apart, of ActiveState, MainPID and NRestarts.
	if n := countLines(calls, "show -p ActiveState"); n < 3 {
		t.Fatalf("%d ActiveState checks, want the one before maintenance and 2 after the restart:\n%s", n, calls)
	}
	if !strings.Contains(logText, "no restart in 2s") {
		t.Fatalf("log:\n%s", logText)
	}
}
