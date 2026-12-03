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
# Fake systemctl. Generation N of the service (0 before the first restart) is
# healthy unless $FAKE/crash.N exists; then every "show" call reports one more
# automatic restart. $FAKE/refuse sets RefuseManualStop=yes, which makes
# "restart" fail as systemd does; $FAKE/restart-fails makes "restart" fail;
# $FAKE/policy sets Restart= (default always); with $FAKE/down.N generation N
# has no process (MainPID 0, inactive). "kill" and "start" start the next
# generation, as Restart=always would after a kill.
set -euo pipefail
echo "systemctl $*" >>"$FAKE/calls"
n=$(cat "$FAKE/restarts" 2>/dev/null || echo 0)
next() {
	n=$((n + 1))
	echo "$n" >"$FAKE/restarts"
	echo 0 >"$FAKE/shows"
}
case "$1" in
restart)
	if [[ -e "$FAKE/refuse" ]]; then
		echo "Failed to restart aurora.service: Operation refused, unit aurora.service may be requested by dependency only" >&2
		exit 1
	fi
	if [[ -e "$FAKE/restart-fails" ]]; then
		echo "Job for aurora.service failed" >&2
		exit 1
	fi
	next
	;;
kill)
	if [[ -e "$FAKE/down.$n" ]]; then
		echo "Failed to kill unit aurora.service: No main process to kill" >&2
		exit 1
	fi
	next
	;;
start)
	next
	;;
show)
	shows=$(( $(cat "$FAKE/shows" 2>/dev/null || echo 0) + 1 ))
	echo "$shows" >"$FAKE/shows"
	restarts=0
	if [[ -e "$FAKE/crash.$n" ]]; then restarts=$shows; fi
	case "$3" in
	MainPID) if [[ -e "$FAKE/down.$n" ]]; then echo 0; else echo $((1000 + n)); fi ;;
	NRestarts) echo "$restarts" ;;
	ActiveState) if [[ -e "$FAKE/down.$n" ]]; then echo inactive; else echo active; fi ;;
	RefuseManualStop) if [[ -e "$FAKE/refuse" ]]; then echo yes; else echo no; fi ;;
	Restart) cat "$FAKE/policy" 2>/dev/null || echo always ;;
	esac
	;;
esac
`

const fakeUtil = `#!/usr/bin/env bash
# Fake aurora-util: exits with $FAKE/rc.<command>, 3 (nothing to install) by
# default, and 0 for --rollback and --clear-rejected.
echo "aurora-util $* token=${GITHUB_TOKEN:-}" >>"$FAKE/calls"
if [[ " $* " == *" --rollback "* || " $* " == *" --clear-rejected "* ]]; then exit 0; fi
exit "$(cat "$FAKE/rc.$1" 2>/dev/null || echo 3)"
`

const fakeLogger = `#!/usr/bin/env bash
echo "logger $*" >>"$FAKE/calls"
`

type maintenanceRun struct {
	t    *testing.T
	bash string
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
		bash: bash,
		root: root,
		fake: fake,
		env: []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			"FAKE=" + fake,
			"GITHUB_TOKEN=",
			"AURORA_MAINT_MAX_DELAY=0",
			"AURORA_MAINT_SETTLE_SECONDS=0",
			"AURORA_MAINT_POLL_SECONDS=1",
			"AURORA_MAINT_RESTART_WAIT=2",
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
	// Through bash, not by executing the file: it was just written, and a
	// process another parallel test forks meanwhile can still hold it open
	// for writing, which makes exec fail with ETXTBSY.
	cmd := exec.Command(m.bash, filepath.Join(m.root, "bin", "aurora-maintenance.sh"))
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
	// The binary was the cause: the rules are not kept from being installed
	// again.
	if !strings.Contains(calls, "aurora-util update-signatures --rules-dir") || !strings.Contains(calls, "--clear-rejected") {
		t.Fatalf("rules rejection not cleared:\n%s", calls)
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

func (m *maintenanceRun) pendingFile() string {
	return filepath.Join(m.root, "state", "maintenance.pending")
}

// With RefuseManualStop=yes systemd refuses "systemctl restart": the job
// restarts the service through SIGTERM and Restart=always instead, and an
// update is not rolled back because of the refusal.
func TestMaintenanceJobRestartsThroughKillWithRefuseManualStop(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	m.set("refuse", "")
	status, calls, logText := m.run()
	if status != 0 {
		t.Fatalf("exit status %d, want 0\n%s\n%s", status, logText, calls)
	}
	if strings.Contains(calls, "systemctl restart") || !strings.Contains(calls, "systemctl kill --kill-whom=main --signal=SIGTERM") {
		t.Fatalf("not restarted through kill:\n%s", calls)
	}
	if strings.Contains(calls, "--rollback") || !strings.Contains(logText, "maintenance complete\n") {
		t.Fatalf("calls:\n%s\nlog:\n%s", calls, logText)
	}
	// A crash loop after the kill is still rolled back.
	m2 := newMaintenanceRun(t)
	m2.set("rc.update-signatures", "0")
	m2.set("refuse", "")
	m2.set("crash.1", "")
	status, calls, logText = m2.run()
	if status != 1 || !strings.Contains(calls, "--rollback") || !strings.Contains(logText, "rolled back the Sigma rules") {
		t.Fatalf("exit status %d\n%s\n%s", status, calls, logText)
	}
}

// A restart that cannot be requested is no evidence against the update: no
// rollback, and the next run checks the installed version.
func TestMaintenanceJobDoesNotRollBackWhenRestartFails(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, file, content string }{
		{"restart fails", "restart-fails", ""},
		{"RefuseManualStop without Restart=always", "policy", "on-failure\n"},
	} {
		m := newMaintenanceRun(t)
		m.set("rc.update-signatures", "0")
		m.set(c.file, c.content)
		if c.file == "policy" {
			m.set("refuse", "")
		}
		status, calls, logText := m.run()
		if status != 1 || strings.Contains(calls, "--rollback") || strings.Contains(calls, "systemctl kill") {
			t.Fatalf("%s: exit status %d\n%s\n%s", c.name, status, calls, logText)
		}
		if !strings.Contains(logText, "the next run checks it") {
			t.Fatalf("%s: log:\n%s", c.name, logText)
		}
		if data, err := os.ReadFile(m.pendingFile()); err != nil || strings.TrimSpace(string(data)) != "rules" {
			t.Fatalf("%s: pending file %q, %v", c.name, data, err)
		}
	}
}

// A run killed before its check leaves the pending file: the next run restarts
// and checks what was installed even though nothing new is available.
func TestMaintenanceJobChecksWhatAnInterruptedRunInstalled(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	if err := os.MkdirAll(filepath.Dir(m.pendingFile()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.pendingFile(), []byte("rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status, calls, logText := m.run()
	if status != 0 || countLines(calls, "systemctl restart") != 1 || !strings.Contains(logText, "did not finish checking them") {
		t.Fatalf("exit status %d\n%s\n%s", status, calls, logText)
	}
	if _, err := os.Stat(m.pendingFile()); !os.IsNotExist(err) {
		t.Fatalf("pending file left after a successful check: %v", err)
	}

	// After a reboot the untested rules crash-loop: the service is not
	// healthy before the run, and they are still rolled back.
	m = newMaintenanceRun(t)
	if err := os.MkdirAll(filepath.Dir(m.pendingFile()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.pendingFile(), []byte("rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.set("crash.0", "")
	m.set("crash.1", "")
	status, calls, logText = m.run()
	if status != 1 || !strings.Contains(calls, "update-signatures --rules-dir") || !strings.Contains(calls, "--rollback") ||
		!strings.Contains(logText, "rolled back the Sigma rules") {
		t.Fatalf("exit status %d\n%s\n%s", status, calls, logText)
	}
}

// A service that did not run steadily before the update: its failure is not
// the update's, so nothing is rolled back.
func TestMaintenanceJobDoesNotRollBackWhenServiceWasDownBefore(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	m.set("crash.0", "")
	m.set("crash.1", "")
	status, calls, logText := m.run()
	if status != 1 || strings.Contains(calls, "--rollback") || !strings.Contains(logText, "did not run steadily before the update either") {
		t.Fatalf("exit status %d\n%s\n%s", status, calls, logText)
	}
}

// Nights with nothing to install still report a service that does not run.
func TestMaintenanceJobAlertsWhenNothingToInstallAndServiceIsDown(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("crash.0", "")
	status, calls, logText := m.run()
	if status != 1 || strings.Contains(calls, "systemctl restart") || strings.Contains(logText, "maintenance complete") ||
		!strings.Contains(logText, "is not running steadily; nothing new was installed") || !strings.Contains(calls, "logger -t aurora-maintenance") {
		t.Fatalf("exit status %d\n%s\n%s", status, calls, logText)
	}
}

// With RefuseManualStop=yes and no main process to kill, a stopped service is
// started instead.
func TestMaintenanceJobStartsAStoppedServiceWithRefuseManualStop(t *testing.T) {
	t.Parallel()
	m := newMaintenanceRun(t)
	m.set("rc.update-signatures", "0")
	m.set("refuse", "")
	m.set("down.0", "")
	status, calls, logText := m.run()
	if status != 0 || strings.Contains(calls, "systemctl kill") || !strings.Contains(calls, "systemctl start") {
		t.Fatalf("exit status %d\n%s\n%s", status, calls, logText)
	}
}
