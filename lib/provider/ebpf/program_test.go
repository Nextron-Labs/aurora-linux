package ebpf

import (
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

// All pids here are above PID_MAX_LIMIT: the processes are gone from /proc.
func TestProgramOf(t *testing.T) {
	l := testListener(t)
	execAt(t, l, goneParent, 1, 100, 5, "/usr/bin/bash", "bash", "-c", "...") // execs at 110
	execAt(t, l, goneChild, goneParent, 200, 6, "/usr/bin/curl", "curl", "-s", "http://a.example")

	for _, c := range []struct {
		what            string
		pid             uint32
		startNs, execID uint64
		image           string
		exec            uint64
	}{
		{"the program that ran", goneChild, 200, 6, "/usr/bin/curl", 6},
		// curl > file: bash's child opens the file, then becomes curl.
		{"before the exec", goneChild, 200, 5, "/usr/bin/curl", 6},
		// The cache still has the program before this one.
		{"exec event missing", goneChild, 200, 7, "", 7},
		{"reused pid", goneChild, 900, 6, "", 6},
		// (echo x > file): bash's child never execs.
		{"forked child", goneOther, 300, 5, "/usr/bin/bash", 5},
		{"unknown process", goneOther, 300, 6, "", 6},
		{"forked before the parent became bash", goneOther, 105, 5, "", 5},
		{"exec ID unknown", goneOther, 300, 0, "", 0},
	} {
		if image, exec, _ := l.programOf(c.pid, goneParent, c.startNs, c.execID); image != c.image || exec != c.exec {
			t.Errorf("%s: programOf() = %q, %d, want %q, %d", c.what, image, exec, c.image, c.exec)
		}
	}
}

// The program of a process Aurora did not see exec is read from /proc once per
// exec: such a process can be a busy service.
func TestProgramOfReadsProcOncePerExec(t *testing.T) {
	l := testListener(t)
	l.procExes.put(goneChild, procIdentity{startNs: 200, execID: 6, exe: "/usr/sbin/mysqld"})
	for _, c := range []struct {
		what            string
		startNs, execID uint64
		image           string
	}{
		{"same program", 200, 6, "/usr/sbin/mysqld"},
		{"another exec", 200, 7, ""},
		{"reused pid", 900, 6, ""},
	} {
		if image, _, _ := l.programOf(goneChild, 1, c.startNs, c.execID); image != c.image {
			t.Errorf("%s: %q, want %q", c.what, image, c.image)
		}
	}
	if ticks, ok := readStartTicks(uint32(os.Getpid())); ok { // Linux
		startNs := ticks * clockTickNs
		pid := uint32(os.Getpid())
		image, _, _ := l.programOf(pid, 1, startNs, 6)
		if image == "" || l.procExes.program(pid, startNs, 6) != image {
			t.Errorf("programOf() = %q, cached %q", image, l.procExes.program(pid, startNs, 6))
		}
	}
}

// File, network and BPF events have no command line or parent of their own;
// alerts on them name both.
func TestAlertsOnOtherEventsNameCommandLineAndParent(t *testing.T) {
	l := testListener(t)
	execAt(t, l, goneParent, 1, 100, 5, "/usr/bin/bash", "bash", "-i")
	execAt(t, l, goneChild, goneParent, 200, 6, "/usr/bin/curl", "curl", "-o", "/tmp/x")

	parse := map[string]func(pid uint32, startNs, execID uint64) (*ebpfEvent, error){
		"file": func(pid uint32, startNs, execID uint64) (*ebpfEvent, error) {
			b := fileEventRecord("/tmp/x", fileFlagKernelPath, 0)
			setIdentity(b, pid, 0, goneParent, startNs, execID)
			return l.parseFileEvent(b)
		},
		"network": func(pid uint32, startNs, execID uint64) (*ebpfEvent, error) {
			b := netRecord(pid, 0, 0, 443, v4mapped(10, 0, 0, 1), v4mapped(203, 0, 113, 5), 2, 1, 0)
			setIdentity(b, pid, 0, goneParent, startNs, execID)
			return l.parseNetEvent(b)
		},
		"bpf": func(pid uint32, startNs, execID uint64) (*ebpfEvent, error) {
			b := make([]byte, bpfEventSize)
			binary.LittleEndian.PutUint32(b[36:], 5)
			setIdentity(b, pid, 0, goneParent, startNs, execID)
			return l.parseBpfEvent(b)
		},
	}
	for kind, parse := range parse {
		evt, err := parse(goneChild, 200, 6)
		if err != nil {
			t.Fatal(err)
		}
		if got := evt.Value("Image").String; got != "/usr/bin/curl" {
			t.Errorf("%s: Image = %q", kind, got)
		}
		wantFields(t, kind, alertFields(t, evt), map[string]string{"CommandLine": "curl -o /tmp/x",
			"ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash -i"})
		// Rules must not match on them.
		if v := evt.Value("CommandLine"); v.Valid {
			t.Errorf("%s: CommandLine is an event field: %q", kind, v.String)
		}

		if evt, err = parse(goneOther, 300, 5); err != nil {
			t.Fatal(err)
		}
		if got := evt.Value("Image").String; got != "/usr/bin/bash" {
			t.Errorf("%s by a forked child: Image = %q", kind, got)
		}
		wantFields(t, kind+" by a forked child", alertFields(t, evt), map[string]string{"CommandLine": "bash -i",
			"ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash -i"})
	}

	// Seen in softirq context: no process at all.
	evt, err := l.parseNetEvent(netRecord(0, 0, 22, 40000, v4mapped(10, 0, 0, 1), v4mapped(203, 0, 113, 5), 2, 0, netFlagNoProcess))
	if err != nil {
		t.Fatal(err)
	}
	wantFields(t, "no process", alertFields(t, evt), map[string]string{})
}

// "curl > file": the event precedes the exec, whose own event is still queued
// when the exec reader has long passed the file event's time.
func TestAlertWaitsForAnExecAfterTheEvent(t *testing.T) {
	l := testListener(t)
	ts := time.Now()
	l.progress(progExec).setRing(func() int { return 1 })
	l.progress(progExec).processed(ts)
	ref := processRef{l: l, pid: goneChild, ppid: goneParent, startNs: 200, execID: 6, exe: "/usr/bin/curl", ns: 300, ts: ts, queued: true}
	go func() {
		time.Sleep(5 * time.Millisecond)
		l.correlator.Store(goneChild, &enrichment.ProcessInfo{PID: goneChild, StartNs: 200, ExecID: 6,
			Image: "/usr/bin/curl", CommandLine: "curl http://a.example"})
	}()
	if cmdline, _, _ := ref.resolve(); cmdline != "curl http://a.example" {
		t.Errorf("CommandLine = %q", cmdline)
	}
	// The process has exec'd yet another program: that event is not coming.
	ref.execID = 5
	start := time.Now()
	if _, same := ref.cached(); same || time.Since(start) >= execWait {
		t.Errorf("same program = %v after %v", same, time.Since(start))
	}
}

// "cat > file": the event was still the shell's, and cat's exec was handled
// before the alert.
func TestAlertOnAForkedChildThatHasSinceExecd(t *testing.T) {
	l := testListener(t)
	execAt(t, l, goneParent, 1, 100, 5, "/usr/bin/bash", "bash", "-c", "cat > file")
	ref := l.processBehind(goneChild, goneParent, 200, 5, 210, time.Now())
	execAt(t, l, goneChild, goneParent, 200, 6, "/usr/bin/cat", "cat")
	cmdline, parent, _ := ref.resolve()
	if ref.exe != "/usr/bin/bash" || cmdline != "bash -c cat > file" || parent != "/usr/bin/bash" {
		t.Errorf("Image = %q, CommandLine = %q, ParentImage = %q", ref.exe, cmdline, parent)
	}
}

// Alerts must not hold up the events when the exec reader stays behind.
func TestAlertWaitsAreBounded(t *testing.T) {
	l := testListener(t)
	l.progress(progExec).setRing(func() int { return 1 })
	ref := processRef{l: l, pid: goneOther, startNs: 200, execID: 6, ns: 300, ts: time.Now().Add(time.Hour)}
	start := time.Now()
	for i := 0; i < 200; i++ { // 10 s without the budget
		ref.cached()
	}
	if d := time.Since(start); d < execWait || d > 2*time.Second {
		t.Errorf("200 alerts waited %v in all", d)
	}
}
