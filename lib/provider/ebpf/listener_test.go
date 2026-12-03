package ebpf

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

func TestInitializeDisablesFailedMonitorAndContinues(t *testing.T) {
	l := NewListener(nil)
	l.enableExec = true
	l.enableFile = true
	l.enableNet = true

	l.initExecFn = func() error { return nil }
	l.initFileFn = func() error { return errors.New("file init failed") }
	l.initNetFn = func() error { return nil }

	if err := l.Initialize(); err != nil {
		t.Fatalf("Initialize() returned unexpected error: %v", err)
	}

	if !l.enableExec {
		t.Fatal("exec source should remain enabled")
	}
	if l.enableFile {
		t.Fatal("file source should be disabled after init failure")
	}
	if !l.enableNet {
		t.Fatal("net source should remain enabled")
	}
}

func TestInitializeFailsWhenAllRequestedMonitorsFail(t *testing.T) {
	l := NewListener(nil)
	l.enableExec = true
	l.enableNet = true

	l.initExecFn = func() error { return errors.New("exec failed") }
	l.initNetFn = func() error { return errors.New("net failed") }

	err := l.Initialize()
	if err == nil {
		t.Fatal("Initialize() expected error when all requested monitors fail")
	}

	if !strings.Contains(err.Error(), "failed to initialize any eBPF monitor") {
		t.Fatalf("expected aggregate initialization error, got: %v", err)
	}
	if l.enableExec {
		t.Fatal("exec source should be disabled after init failure")
	}
	if l.enableNet {
		t.Fatal("net source should be disabled after init failure")
	}
}

// execRecord builds an exec ring buffer record as exec_monitor.c emits it.
func execRecord(pid, ppid uint32, filename string, argv ...string) []byte {
	args := strings.Join(argv, "\x00") + "\x00"
	b := make([]byte, execEventSize, execEventSize+len(args))
	binary.LittleEndian.PutUint32(b[8:], pid)
	binary.LittleEndian.PutUint32(b[12:], ppid)
	copy(b[40:296], filename)
	binary.LittleEndian.PutUint32(b[296:], uint32(len(filename)))
	binary.LittleEndian.PutUint32(b[308:], uint32(len(args)))
	return append(b, args...)
}

// TestExecEventsFeedParentCorrelation checks that the listener, the only
// writer of the parent process cache, stores each exec and fills a child's
// parent fields from it.
func TestExecEventsFeedParentCorrelation(t *testing.T) {
	corr, err := enrichment.NewCorrelator(64)
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(corr)
	if l.userCache, err = NewUserCache(4); err != nil {
		t.Fatal(err)
	}
	// Pids above PID_MAX_LIMIT (4194304) never exist: nothing comes from /proc.
	const grandparent, parent, child = 4194399, 4194400, 4194401

	if _, _, err := l.parseExecEventDetails(execRecord(parent, grandparent, "/usr/bin/python3", "python3", "exploit.py")); err != nil {
		t.Fatal(err)
	}
	got := corr.Lookup(parent)
	if got == nil || got.Image != "/usr/bin/python3" || got.CommandLine != "python3 exploit.py" {
		t.Fatalf("parent not cached: %+v", got)
	}

	evt, _, err := l.parseExecEventDetails(execRecord(child, parent, "/bin/sh", "sh", "-c", "id"))
	if err != nil {
		t.Fatal(err)
	}
	if v := evt.Value("ParentImage").String; v != "/usr/bin/python3" {
		t.Errorf("ParentImage = %q", v)
	}
	if v := evt.Value("ParentCommandLine").String; v != "python3 exploit.py" {
		t.Errorf("ParentCommandLine = %q", v)
	}
	if corr.Len() != 2 {
		t.Errorf("correlator holds %d entries, want 2", corr.Len())
	}
}

func TestIdentityCacheIsByteBounded(t *testing.T) {
	ic := newIdentityCache(16384)
	// An exe path near PATH_MAX, as a binary deep in a user-made directory
	// tree has; each entry gets its own string, as from /proc.
	for pid := uint32(1); pid <= 16384; pid++ {
		ic.put(pid, procIdentity{startNs: 1, exe: "/" + strings.Repeat("d", 4094), auid: "1000"})
	}
	if b := ic.c.Bytes(); b > identityCacheBytes {
		t.Fatalf("identity cache holds %d bytes, budget %d", b, identityCacheBytes)
	}
	if ic.c.Len() >= 16384 {
		t.Fatalf("identity cache kept all %d entries", ic.c.Len())
	}
	if exe, _ := ic.resolve(16384, 1, 0); len(exe) != 4095 {
		t.Error("most recent identity evicted")
	}
}
