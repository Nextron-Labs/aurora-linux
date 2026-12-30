package ebpf

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/logging/alerttest"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// Pids above PID_MAX_LIMIT (4194304) never exist: nothing comes from /proc.
const goneParent, goneChild, goneOther = 4194400, 4194401, 4194402

func testListener(t *testing.T) *Listener {
	t.Helper()
	corr, err := enrichment.NewCorrelator(64)
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(corr)
	if l.userCache, err = NewUserCache(4); err != nil {
		t.Fatal(err)
	}
	return l
}

// execAt parses an exec of a process that started at startNs and returns its
// process_creation event and auditd records.
func execAt(t *testing.T, l *Listener, pid, ppid uint32, startNs, execID uint64, filename string, argv ...string) (*ebpfEvent, []provider.Event) {
	t.Helper()
	raw := execRecord(pid, ppid, filename, argv...)
	binary.LittleEndian.PutUint64(raw[0:], startNs+10) // execs 10 ns after its start
	binary.LittleEndian.PutUint64(raw[312:], startNs)
	binary.LittleEndian.PutUint64(raw[320:], execID)
	evt, details, err := l.parseExecEventDetails(raw)
	if err != nil {
		t.Fatal(err)
	}
	if details.raw.StartNs != startNs || details.raw.ExecID != execID {
		t.Fatalf("start %d exec %d decoded as %d, %d", startNs, execID, details.raw.StartNs, details.raw.ExecID)
	}
	return evt, l.auditEventsForExec(details, evt.ts)
}

func alertFields(t *testing.T, e provider.Event) map[string]string {
	t.Helper()
	af, ok := e.(provider.AlertFielder)
	if !ok {
		t.Fatalf("%T has no alert fields", e)
	}
	return af.AlertFields()
}

func wantFields(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: alert fields\n got %q\nwant %q", what, got, want)
	}
}

// A git pull over SSH: the key rule matches the SYSCALL record, which holds
// neither the arguments nor the parent.
func TestAuditAlertNamesCommandLineParentAndRule(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "key.yml"), []byte(`title: Suspicious C2 Activities
id: f7158a64-6204-4d6d-868a-6e6378b467e0
level: medium
logsource: {product: linux, service: auditd}
detection:
  selection: {key: susp_activity}
  condition: selection
`), 0o600); err != nil {
		t.Fatal(err)
	}
	logger, out := alerttest.NewLogger()
	c := sigma.New(sigma.Config{Logger: logger, MinLevel: "info"})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}

	l := testListener(t)
	execAt(t, l, goneParent, 1, 100, 1, "/usr/bin/git", "git", "pull")
	_, records := execAt(t, l, goneChild, goneParent, 200, 2, "/usr/bin/ssh", "/usr/bin/ssh", "git@github.com", "git-upload-pack 'a/b.git'")
	for _, r := range records {
		if r.Value("CommandLine").Valid || r.Value("ParentImage").Valid || r.Value("audit_rule").Valid {
			t.Errorf("%s record exposes alert fields to the rules", r.Value("type").String)
		}
		if err := c.HandleEvent(r); err != nil {
			t.Fatal(err)
		}
	}
	alerts := alerttest.Decode(t, out.String())
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	for k, want := range map[string]string{
		"type": "SYSCALL", "key": "susp_activity", "exe": "/usr/bin/ssh", "ppid": fmt.Sprint(goneParent),
		"CommandLine":       "/usr/bin/ssh git@github.com git-upload-pack 'a/b.git'",
		"ParentImage":       "/usr/bin/git",
		"ParentCommandLine": "git pull",
		"audit_rule":        "-w /usr/bin/ssh -p x -k susp_activity",
	} {
		if alerts[0][k] != want {
			t.Errorf("%s = %v, want %q", k, alerts[0][k], want)
		}
	}
}

func TestAuditRuleTexts(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	for _, c := range []struct {
		path   string
		access accessPerm
		want   string
	}{
		{"/etc/ld.so.preload", permWrite, "-w /etc/ld.so.preload -p wa -k systemwide_preloads"},
		{"/home/bob/.bashrc", permAttr, "-w /home/*/.bashrc -p wa -k shell_config"},
		{"/etc/login.defs", permRead, "-w /etc/login.defs -p r -k password_policy"},
		{"/var/run/system.pid", permRead, "-w /var/run/system.pid -p rwa -k bpfdoor"},
		{"/etc/systemd/system/x.service", permWrite, "-w /etc/systemd/system/* -p w -k systemd"},
	} {
		r, ok := ws.match(c.path, c.access)
		if !ok || r.String() != c.want {
			t.Errorf("%s: rule %v, want %s", c.path, r, c.want)
		}
	}

	raw := &bpfHookEvent{Op: hookOpOpen, Access: uint32(permWrite)}
	raw.PathLen = uint32(copy(raw.Path[:], "/etc/ld.so.preload"))
	recs := auditRecordsForHook(raw, &auditProc{}, ws, nil, nil)
	if len(recs) != 1 {
		t.Fatalf("got %d records", len(recs))
	}
	wantFields(t, "watched file", alertFields(t, recs[0]), map[string]string{
		"audit_rule": "-w /etc/ld.so.preload -p wa -k systemwide_preloads"})

	// connect(2) is keyed by a syscall rule; sysinfo(2) has no key.
	raw = &bpfHookEvent{Op: hookOpConnect, PathLen: 16}
	raw.Path[0] = 2 // AF_INET
	recs = auditRecordsForHook(raw, &auditProc{}, ws, nil, nil)
	wantFields(t, "connect", alertFields(t, recs[0]), map[string]string{
		"audit_rule": "-a always,exit -S connect -k network_connect_4"})
	recs = auditRecordsForHook(&bpfHookEvent{Op: hookOpSysinfo}, &auditProc{}, ws, nil, nil)
	wantFields(t, "sysinfo", alertFields(t, recs[0]), map[string]string{})
}

// The mknod rule matches the SYSCALL record, which doesn't name the file. The
// alert must, whichever probe saw the call, and the file must not become a
// field of the record.
func TestMknodAlertNamesTheFile(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	hook := func(path string, mode, flags uint32) []provider.Event {
		raw := &bpfHookEvent{Op: hookOpMknodSpecial, Access: uint32(permWrite), Mode: mode, Flags: flags}
		raw.PathLen = uint32(copy(raw.Path[:], path))
		return auditRecordsForHook(raw, &auditProc{}, ws, nil, nil)
	}
	call := func(op uint32, path string, mode uint32) []provider.Event {
		raw := &bpfAuditEvent{Op: op, Dfd: atFDCWD, Flags: mode}
		raw.PathLen = uint32(copy(raw.Path[:], path))
		return auditRecordsForSyscall(raw, &auditProc{}, ws, nil)
	}
	for _, c := range []struct {
		what       string
		recs       []provider.Event
		name, kind string
	}{
		{"fifo", hook("/run/systemd/sessions/4.ref", 0o010600, 0), "/run/systemd/sessions/4.ref", "fifo"},
		{"disk", hook("/tmp/sda", 0o060644, 0), "/tmp/sda", "block device"},
		{"incomplete path", hook("/d/e/null", 0o020666, hookFlagPath1Partial), ".../d/e/null", "character device"},
		{"no path", hook("", 0o020666, 0), "", "character device"},
		{"mknod(2)", call(auditOpMknod, "/tmp/p", 0o010644), "/tmp/p", "fifo"},
		{"mknodat(2)", call(auditOpMknodat, "/tmp/../dev/x", 0o020600), "/dev/x", "character device"},
		{"mknodat(2), no type", call(auditOpMknodat, "/tmp/f", 0o644), "/tmp/f", "regular file"},
		{"mknodat(2), invalid type", call(auditOpMknodat, "/tmp/f", 0o040755), "/tmp/f", ""},
	} {
		if len(c.recs) != 1 {
			t.Fatalf("%s: got %d records", c.what, len(c.recs))
		}
		want := map[string]string{}
		if c.name != "" {
			want["name"] = c.name
		}
		if c.kind != "" {
			want["file_type"] = c.kind
		}
		wantFields(t, c.what, alertFields(t, c.recs[0]), want)
		if c.recs[0].Value("name").Valid || c.recs[0].Value("file_type").Valid {
			t.Errorf("%s: rules can see the file", c.what)
		}
	}

	// A watched path also gets its PATH record, as with auditd.
	recs := hook("/etc/systemd/system/x.service", 0o010600, 0)
	if len(recs) != 2 || recs[1].Value("name").String != "/etc/systemd/system/x.service" {
		t.Fatalf("watched path: %d records", len(recs))
	}
	if _, ok := alertFields(t, recs[1])["file_type"]; ok {
		t.Error("the PATH record has the SYSCALL record's file_type")
	}
}

// A record made later by a process must get that process's data, not that of
// another process with the same pid or of another program it exec'd.
func TestAlertFieldsOfLaterRecords(t *testing.T) {
	l := testListener(t)
	execAt(t, l, goneParent, 1, 100, 1, "/usr/bin/bash", "bash", "-i")
	execAt(t, l, goneChild, goneParent, 200, 7, "/usr/bin/tee", "tee", "/etc/ld.so.preload")

	record := func(startNs, execID, ns uint64) provider.Event {
		p := &auditProc{pid: goneChild, ppid: goneParent, syscallName: "openat"}
		recs := []provider.Event{p.event(p.baseFields("PATH"))}
		l.withProcess(recs, p, startNs, execID, ns)
		return recs[0]
	}
	parent := map[string]string{"ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash -i"}
	full := map[string]string{"CommandLine": "tee /etc/ld.so.preload",
		"ParentImage": "/usr/bin/bash", "ParentCommandLine": "bash -i"}

	wantFields(t, "same process and program", alertFields(t, record(200, 7, 300)), full)
	wantFields(t, "an earlier program of the process", alertFields(t, record(200, 6, 205)), parent)
	// Records of the syscall tracepoints carry no exec ID: the time decides.
	wantFields(t, "after the exec", alertFields(t, record(200, 0, 300)), full)
	wantFields(t, "before the exec", alertFields(t, record(200, 0, 205)), parent)
	wantFields(t, "start time unknown", alertFields(t, record(0, 7, 300)), map[string]string{})
	// Another process with this pid. Its parent was running when it started.
	wantFields(t, "reused pid", alertFields(t, record(900, 7, 950)), parent)
	// It started before the process now cached under its parent's pid.
	wantFields(t, "reused parent pid", alertFields(t, record(50, 7, 60)), map[string]string{})
}

// The exec event is still queued when the process's next event raises an alert.
func TestAlertWaitsForTheQueuedExecEvent(t *testing.T) {
	l := testListener(t)
	execs := l.progress(progExec)
	pending := func() int { return 1 }
	execs.setRing(pending)
	ts := time.Now()
	ref := processRef{l: l, pid: goneChild, ppid: goneParent, startNs: 200, execID: 7, ns: 300, ts: ts}

	go func() {
		time.Sleep(5 * time.Millisecond)
		l.correlator.Store(goneChild, &enrichment.ProcessInfo{PID: goneChild, StartNs: 200, ExecID: 7,
			Image: "/usr/bin/rm", CommandLine: "rm -f /etc/ld.so.preload", ParentImage: "/usr/bin/bash"})
	}()
	if cmdline, parent, _ := ref.resolve(); cmdline != "rm -f /etc/ld.so.preload" || parent != "/usr/bin/bash" {
		t.Errorf("resolve() = %q, %q", cmdline, parent)
	}

	// Without an exec ID, the entry counts once no later exec can be queued.
	byTime := ref
	byTime.execID = 0
	if cmdline, parent, _ := byTime.resolve(); cmdline != "" || parent != "/usr/bin/bash" {
		t.Errorf("reader behind: resolve() = %q, %q", cmdline, parent)
	}

	// No exec event will come: the reader is past the record, or never
	// catches up.
	other := ref
	other.pid = goneOther
	execs.processed(ts)
	if cmdline, _, _ := byTime.resolve(); cmdline != "rm -f /etc/ld.so.preload" {
		t.Errorf("reader caught up: resolve() = %q", cmdline)
	}
	start := time.Now()
	if info, _ := other.cached(); info != nil || time.Since(start) > execWait {
		t.Errorf("caught up: cached() = %+v after %v", info, time.Since(start))
	}
	other.ts = ts.Add(time.Second)
	start = time.Now()
	if info, _ := other.cached(); info != nil || time.Since(start) < execWait || time.Since(start) > 10*execWait {
		t.Errorf("behind: cached() = %+v after %v", info, time.Since(start))
	}
}

func TestParentOfRejectsReusedPids(t *testing.T) {
	l := testListener(t)
	store := func(pid uint32, startNs uint64, image string) {
		l.correlator.Store(pid, &enrichment.ProcessInfo{PID: pid, StartNs: startNs, Image: image, CommandLine: image + " -x"})
	}
	check := func(what string, ppid uint32, childStartNs uint64, want string) {
		t.Helper()
		image, cmdline := l.parentOf(ppid, childStartNs)
		wantCmdline := ""
		if want != "" {
			wantCmdline = want + " -x"
		}
		if image != want || cmdline != wantCmdline {
			t.Errorf("%s: parent = %q, %q, want %q", what, image, cmdline, want)
		}
	}
	store(goneParent, 500, "/usr/bin/bash")
	check("started before the child", goneParent, 600, "/usr/bin/bash")
	check("started after the child", goneParent, 400, "")
	check("never seen", goneOther, 400, "")

	// The process_creation event must not get the rejected entry either.
	evt, _ := execAt(t, l, goneChild, goneParent, 400, 1, "/usr/bin/id", "id")
	if v := evt.Value("ParentImage").String; v != "" {
		t.Errorf("ParentImage = %q from a process that started after the child", v)
	}
}
