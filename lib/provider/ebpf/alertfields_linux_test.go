package ebpf

import (
	"math"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

// While the parent runs, its start time in /proc tells a stale cache entry
// (the pid's previous owner) from its own.
func TestParentOfRunningProcess(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := uint32(cmd.Process.Pid)
	// Start can return before /proc shows the new program: until its exec is
	// done, the command line is empty or still the test binary's.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		raw, err := readCmdline(pid)
		if err != nil {
			t.Fatal(err)
		}
		cmdline, _ := joinCmdline(raw)
		if cmdline == "sleep 60" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sleep did not start: command line %q", cmdline)
		}
	}
	ticks, ok := readStartTicks(pid)
	if !ok {
		t.Fatal("no start time")
	}
	startNs := ticks * clockTickNs
	earlier := startNs / 2 // not "- 5 s", which wraps around right after boot
	sleep, err := readExeLink(pid)
	if err != nil {
		t.Fatal(err)
	}

	l := testListener(t)
	check := func(what string, childStartNs uint64, wantImage, wantCmdline string) {
		t.Helper()
		image, cmdline := l.parentOf(pid, childStartNs)
		if image != wantImage || cmdline != wantCmdline {
			t.Errorf("%s: parent = %q, %q, want %q, %q", what, image, cmdline, wantImage, wantCmdline)
		}
	}
	const later = math.MaxInt64
	check("not cached", later, sleep, "sleep 60")
	check("not cached, started after the child", earlier, "", "")

	l.correlator.Store(pid, &enrichment.ProcessInfo{PID: pid, StartNs: startNs, Image: "/cached", CommandLine: "cached"})
	check("cached", later, "/cached", "cached")
	l.correlator.Store(pid, &enrichment.ProcessInfo{PID: pid, StartNs: earlier, Image: "/stale", CommandLine: "stale"})
	check("stale entry", later, sleep, "sleep 60")

	// In a pid namespace of its own, Aurora's /proc shows other processes
	// under the kernel's pids.
	l.SetHostPID(uint32(os.Getpid()) + 1)
	check("foreign /proc", later, "/stale", "stale")
	l.correlator.Store(pid, &enrichment.ProcessInfo{PID: pid + 1})
}

// A process that is older than Aurora or forked without an exec is not
// cached: its command line comes from /proc, if it still is that process.
func TestAlertFieldsFromProc(t *testing.T) {
	self := uint32(os.Getpid())
	ticks, ok := readStartTicks(self)
	if !ok {
		t.Fatal("no start time")
	}
	exe, err := readExeLink(self)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readCmdline(self)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := joinCmdline(raw)

	l := testListener(t)
	ref := processRef{l: l, pid: self, ppid: uint32(os.Getppid()), startNs: ticks * clockTickNs, execID: 9, exe: exe}
	cmdline, parentImage, _ := ref.resolve()
	if cmdline != want || parentImage == "" {
		t.Errorf("resolve() = %q, %q, want %q and a parent", cmdline, parentImage, want)
	}
	other := ref
	other.exe = "/usr/bin/other"
	if cmdline, _, _ := other.resolve(); cmdline != "" {
		t.Errorf("command line of another program: %q", cmdline)
	}
	reused := ref
	reused.startNs -= 5e9
	if cmdline, _, _ := reused.resolve(); cmdline != "" {
		t.Errorf("command line of another process: %q", cmdline)
	}
}
