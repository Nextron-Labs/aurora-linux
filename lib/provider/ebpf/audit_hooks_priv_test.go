package ebpf

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
)

func recordsFor(e *bpfHookEvent) []string {
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{})
	var out []string
	for _, ev := range auditRecordsForHook(e, execProc("/tmp/x", "x", 1000), ws, reg, nil) {
		out = append(out, ev.Value("type").String+" "+ev.Value("SYSCALL").String+" "+ev.Value("name").String+
			" key="+ev.Value("key").String+" a0="+ev.Value("a0").String+" a1="+ev.Value("a1").String+
			" a2="+ev.Value("a2").String+" a3="+ev.Value("a3").String+
			" fstype="+ev.Value("fstype").String+" lport="+ev.Value("lport").String)
	}
	return out
}

func TestSetuidRecord(t *testing.T) {
	for flags, name := range map[uint32]string{1: "setuid", 2: "setreuid", 4: "setresuid", 8: "setfsuid"} {
		got := recordsFor(&bpfHookEvent{Op: hookOpSetuid, Pid: 1, Access: flags, WatchID: 0, Mode: 0, WatchID2: 0})
		if len(got) != 1 || !strings.HasPrefix(got[0], "SYSCALL "+name+" ") || !strings.Contains(got[0], "key=privilege_escalation") {
			t.Fatalf("flags %d: %v", flags, got)
		}
	}
}

func TestCapsetRecord(t *testing.T) {
	// CAP_SYS_ADMIN (21) and CAP_BPF (39) gained.
	gained := uint64(1<<21 | 1<<39)
	got := recordsFor(&bpfHookEvent{Op: hookOpCapset, Pid: 1, WatchID: uint32(gained), WatchID2: uint32(gained >> 32)})
	if len(got) != 1 || !strings.Contains(got[0], "SYSCALL capset") || !strings.Contains(got[0], "a0=8000200000") {
		t.Fatalf("capset: %v", got)
	}
}

func TestMountRecords(t *testing.T) {
	e := &bpfHookEvent{Op: hookOpMount, Pid: 1, Mode: 0x1000}
	copy(e.Path[:], "/mnt/x")
	e.PathLen = 7
	d := "cgroup\x00none\x00"
	copy(e.Path2[:], d)
	e.Path2Len = uint32(len(d))
	got := recordsFor(e)
	if len(got) != 3 ||
		!strings.Contains(got[0], "SYSCALL mount") || !strings.Contains(got[0], "fstype=cgroup") ||
		!strings.Contains(got[0], "a3=1000") || !strings.Contains(got[0], "key=mount") ||
		!strings.Contains(got[1], "PATH mount /mnt/x") || !strings.Contains(got[2], "none") {
		t.Fatalf("mount: %q", got)
	}
	// a bind mount without a type
	e2 := &bpfHookEvent{Op: hookOpMount, Pid: 1}
	copy(e2.Path[:], "/t")
	e2.PathLen = 3
	d2 := "\x00/src\x00"
	copy(e2.Path2[:], d2)
	e2.Path2Len = uint32(len(d2))
	if got := recordsFor(e2); len(got) != 3 || strings.Contains(got[0], "fstype=c") || !strings.Contains(got[2], "/src") {
		t.Fatalf("bind mount: %q", got)
	}
}

func TestMountThatOnlyChangesFlagsHasNoPathRecords(t *testing.T) {
	mk := func(flags uint32, target, fstype, src string) *bpfHookEvent {
		e := &bpfHookEvent{Op: hookOpMount, Pid: 1, Mode: flags}
		copy(e.Path[:], target)
		e.PathLen = uint32(len(target)) + 1
		d := fstype + "\x00" + src + "\x00"
		copy(e.Path2[:], d)
		e.Path2Len = uint32(len(d))
		return e
	}
	const sysrq = "/proc/sysrq-trigger"
	for name, tc := range map[string]struct {
		ev       *bpfHookEvent
		wantPath bool
	}{
		"bind onto itself":           {mk(msBind, sysrq, "", sysrq), false},
		"recursive bind onto itself": {mk(msBind|0x4000, sysrq, "", sysrq+"/"), false},
		"remount read-only":          {mk(msRemount|msBind|1, sysrq, "", ""), false},
		"plain remount":              {mk(msRemount, "/mnt", "", ""), false},
		"bind of another path":       {mk(msBind, "/t", "", "/src"), true},
		"same name, no bind flag":    {mk(0, "/t", "ext4", "/t"), true},
		"new tmpfs":                  {mk(0, "/mnt", "tmpfs", "none"), true},
	} {
		got := recordsFor(tc.ev)
		if len(got) == 0 || !strings.Contains(got[0], "SYSCALL mount") {
			t.Errorf("%s: no SYSCALL record: %q", name, got)
			continue
		}
		hasPath := len(got) > 1
		if hasPath != tc.wantPath {
			t.Errorf("%s: PATH records = %v, want %v: %q", name, hasPath, tc.wantPath, got)
		}
		for _, r := range got {
			if !tc.wantPath && strings.Contains(r, "sysrq-trigger") {
				t.Errorf("%s: record names the target: %q", name, r)
			}
		}
	}
}

func TestListenAndIoUringRecords(t *testing.T) {
	got := recordsFor(&bpfHookEvent{Op: hookOpListen, Pid: 1, Access: 4444, Mode: 2, WatchID: 128})
	if len(got) != 1 || !strings.Contains(got[0], "SYSCALL listen") || !strings.Contains(got[0], "lport=4444") ||
		!strings.Contains(got[0], "a1=80") || !strings.Contains(got[0], "key=network_listen") {
		t.Fatalf("listen: %v", got)
	}
	got = recordsFor(&bpfHookEvent{Op: hookOpIoUringSetup, Pid: 1, Access: 64})
	if len(got) != 1 || !strings.Contains(got[0], "SYSCALL io_uring_setup") || !strings.Contains(got[0], "a0=40") {
		t.Fatalf("io_uring_setup: %v", got)
	}
}

func TestNewRecordFieldsAreInCatalog(t *testing.T) {
	for _, f := range []string{"lport", "fstype", "a0", "a3", "name", "nametype", "item", "key"} {
		if !IsAuditStyleField(f) {
			t.Errorf("%s missing from the audit field catalog", f)
		}
	}
}

// The new records must be consumable by Sigma rules: one small rule per
// record, evaluated against records built from raw hook events.
func TestNewRecordsMatchSigmaRules(t *testing.T) {
	dir := t.TempDir()
	rules := map[string]string{
		"setuid":  "type: SYSCALL\n    key: privilege_escalation\n    SYSCALL: setresuid\n    a1: '0'",
		"capset":  "type: SYSCALL\n    SYSCALL: capset",
		"mount":   "type: SYSCALL\n    SYSCALL: mount\n    fstype: tmpfs",
		"listen":  "type: SYSCALL\n    SYSCALL: listen\n    lport: '4444'",
		"iouring": "type: SYSCALL\n    SYSCALL: io_uring_setup",
		"bindsrc": "type: PATH\n    name: /src",
	}
	n := 0
	for name, sel := range rules {
		n++
		body := "title: Test " + name + "\nid: 00000000-0000-4000-8000-00000000000" + strconv.Itoa(n) +
			"\nstatus: test\nlogsource: {product: linux, service: auditd}\ndetection:\n  selection:\n    " +
			sel + "\n  condition: selection\nlevel: low\n"
		if err := os.WriteFile(filepath.Join(dir, name+".yml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := sigma.New(sigma.Config{RuleDirs: []string{dir}, MinLevel: "info", NoCollapseWS: true})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	bind := &bpfHookEvent{Op: hookOpMount, Pid: 1}
	copy(bind.Path[:], "/t")
	bind.PathLen = 3
	d := "\x00/src\x00" // bind mount: empty fstype slot, then the source
	copy(bind.Path2[:], d)
	bind.Path2Len = uint32(len(d))
	tmpfs := &bpfHookEvent{Op: hookOpMount, Pid: 1}
	copy(tmpfs.Path[:], "/mnt")
	tmpfs.PathLen = 5
	d = "tmpfs\x00none\x00"
	copy(tmpfs.Path2[:], d)
	tmpfs.Path2Len = uint32(len(d))

	cases := []struct {
		ev    *bpfHookEvent
		title string
	}{
		{&bpfHookEvent{Op: hookOpSetuid, Pid: 1, Access: 4}, "Test setuid"},
		{&bpfHookEvent{Op: hookOpCapset, Pid: 1, WatchID: 1 << 21}, "Test capset"},
		{tmpfs, "Test mount"},
		{bind, "Test bindsrc"},
		{&bpfHookEvent{Op: hookOpListen, Pid: 1, Access: 4444, Mode: 2}, "Test listen"},
		{&bpfHookEvent{Op: hookOpIoUringSetup, Pid: 1, Access: 8}, "Test iouring"},
	}
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{})
	for _, tc := range cases {
		hit := false
		for _, e := range auditRecordsForHook(tc.ev, execProc("/bin/sh", "sh", 0), ws, reg, nil) {
			f := map[string]string{}
			e.ForEach(func(k, v string) { f[k] = v })
			for _, r := range c.EvalFieldsMap(f) {
				hit = hit || r.Title == tc.title
			}
		}
		if !hit {
			t.Errorf("%q not triggered", tc.title)
		}
	}
	// A bind mount must not be reported with its source as the fstype.
	for _, e := range auditRecordsForHook(bind, execProc("/bin/sh", "sh", 0), ws, reg, nil) {
		if e.Value("fstype").String != "" {
			t.Errorf("bind mount fstype = %q, want empty", e.Value("fstype").String)
		}
	}
}
