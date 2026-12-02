package ebpf

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

var allCanarySources = []string{SourceProcessExec, SourceFileCreate, SourceNetConnect, SourceAudit}

// caughtUp: every reader has processed an event newer than the helper's.
func caughtUp(string, time.Time) (bool, bool, uint64) { return true, true, 1 }

func seenRun(srcs ...string) *canaryRun {
	r := &canaryRun{pid: 42, seen: map[string]bool{}}
	for _, s := range srcs {
		r.seen[s] = true
	}
	return r
}

func TestParseCanaryReport(t *testing.T) {
	r := parseCanaryReport([]byte("exec ok\nsysinfo ok\ncreate fail /run/aurora-linux: read-only file system\n" +
		"bogus ok\nconnect fail\nconnect"))
	if !r.done[actExec] || !r.done[actSysinfo] || r.done[actCreate] || r.done[actConnect] {
		t.Fatalf("done = %v", r.done)
	}
	if r.failed[actCreate] != "/run/aurora-linux: read-only file system" || r.failed[actConnect] != "unknown error" {
		t.Fatalf("failed = %v", r.failed)
	}
	if _, ok := r.done["bogus"]; ok {
		t.Fatal("unknown action accepted")
	}
	// A truncated last line ("connect" without newline) is not a report.
	if r := parseCanaryReport([]byte("exec ok\nconnect ok")); r.done[actConnect] {
		t.Fatal("truncated line accepted")
	}
}

// A source whose action failed (here: the probe file could not be created)
// is inconclusive, not blind, even though its reader caught up.
func TestCanaryFailedActionIsInconclusive(t *testing.T) {
	c := &Canary{}
	rep := parseCanaryReport([]byte("exec ok\nsysinfo ok\n" +
		"create fail /run/aurora-linux: read-only file system; /tmp: no such file or directory\nconnect ok\n"))
	run := seenRun(SourceProcessExec, SourceNetConnect, SourceAudit)
	res := c.verdict(run, allCanarySources, rep, "", time.Now(), 10*time.Millisecond, time.Second, caughtUp, nil)
	if len(res.Missing) != 0 || len(res.Lagging) != 0 {
		t.Fatalf("got %+v, want no blind source", res)
	}
	why := res.Inconclusive[SourceFileCreate]
	if len(res.Inconclusive) != 1 || !strings.Contains(why, "create its probe file") ||
		!strings.Contains(why, "/run/aurora-linux: read-only file system") {
		t.Fatalf("inconclusive = %v", res.Inconclusive)
	}
}

// Loopback unavailable: the connect action fails, NetConnect is inconclusive.
func TestCanaryFailedConnectIsInconclusive(t *testing.T) {
	c := &Canary{}
	rep := parseCanaryReport([]byte("exec ok\nsysinfo ok\ncreate ok\nconnect fail network is unreachable\n"))
	res := c.verdict(seenRun(SourceProcessExec, SourceFileCreate, SourceAudit), allCanarySources, rep, "",
		time.Now(), 10*time.Millisecond, time.Second, caughtUp, nil)
	if len(res.Missing) != 0 || !strings.Contains(res.Inconclusive[SourceNetConnect], "network is unreachable") {
		t.Fatalf("got %+v", res)
	}
}

// A helper killed by the watchdog half-way: the actions it reported are
// verified, the others are inconclusive.
func TestCanaryKilledHelperIsInconclusive(t *testing.T) {
	c := &Canary{}
	rep := parseCanaryReport([]byte("exec ok\nsysinfo ok\n"))
	res := c.verdict(seenRun(SourceProcessExec), allCanarySources, rep, helperExitCause(nil, true),
		time.Now(), 10*time.Millisecond, time.Second, caughtUp, nil)
	// sysinfo was done but its event never came: that source is blind.
	if !slices.Equal(res.Missing, []string{SourceAudit}) {
		t.Fatalf("missing = %v", res.Missing)
	}
	for _, s := range []string{SourceFileCreate, SourceNetConnect} {
		if !strings.Contains(res.Inconclusive[s], "did not finish within 5s and was killed") {
			t.Errorf("%s: %q", s, res.Inconclusive[s])
		}
	}
	if len(res.Inconclusive) != 2 {
		t.Fatalf("inconclusive = %v", res.Inconclusive)
	}
}

// A helper that died before reporting anything leaves the file, network and
// audit sources inconclusive. Its start was an exec, so the exec source is
// still verified.
func TestCanaryAbnormalExitIsInconclusive(t *testing.T) {
	err := exec.Command("sh", "-c", "exit 3").Run()
	cause := helperExitCause(err, false)
	if cause != "the canary helper exited with status 3" {
		t.Fatalf("cause = %q", cause)
	}
	c := &Canary{}
	res := c.verdict(seenRun(SourceProcessExec), allCanarySources, parseCanaryReport(nil), cause, time.Now(),
		10*time.Millisecond, time.Second, caughtUp, nil)
	if len(res.Missing) != 0 || len(res.Inconclusive) != len(allCanarySources)-1 {
		t.Fatalf("got %+v", res)
	}
	if _, ok := res.Inconclusive[SourceProcessExec]; ok {
		t.Fatalf("exec inconclusive: %q", res.Inconclusive[SourceProcessExec])
	}
	if !strings.Contains(res.Inconclusive[SourceAudit], "exited with status 3") {
		t.Fatalf("audit: %q", res.Inconclusive[SourceAudit])
	}
}

// Killing the helper before it reports must not hide a blinded exec sensor:
// the helper's start was an exec, so a missing exec event is still blind.
func TestCanaryKilledHelperCannotHideBlindExec(t *testing.T) {
	err := exec.Command("sh", "-c", "kill -KILL $$").Run()
	cause := helperExitCause(err, false)
	c := &Canary{}
	res := c.verdict(seenRun(), allCanarySources, parseCanaryReport(nil), cause, time.Now(),
		10*time.Millisecond, time.Second, caughtUp, nil)
	if !slices.Equal(res.Missing, []string{SourceProcessExec}) {
		t.Fatalf("missing = %v, want the exec source blind", res.Missing)
	}
	if len(res.Inconclusive) != len(allCanarySources)-1 ||
		!strings.Contains(res.Inconclusive[SourceFileCreate], "killed by signal 9") {
		t.Fatalf("inconclusive = %v", res.Inconclusive)
	}
}

func TestHelperExitCause(t *testing.T) {
	if helperExitCause(nil, false) != "" {
		t.Fatal("normal exit reported as failure")
	}
	err := exec.Command("sh", "-c", "kill -KILL $$").Run()
	if got := helperExitCause(err, false); !strings.Contains(got, "killed by signal 9") {
		t.Fatalf("got %q", got)
	}
}

// The real blind case is unchanged: the helper did everything, the reader
// caught up, the event never came.
func TestCanaryBlindSourceStillMissing(t *testing.T) {
	c := &Canary{}
	rep := parseCanaryReport([]byte("exec ok\nsysinfo ok\ncreate ok\nconnect ok\n"))
	res := c.verdict(seenRun(SourceProcessExec, SourceNetConnect, SourceAudit), allCanarySources, rep, "",
		time.Now(), 10*time.Millisecond, time.Second, caughtUp, nil)
	if !slices.Equal(res.Missing, []string{SourceFileCreate}) || len(res.Inconclusive) != 0 {
		t.Fatalf("got %+v, want FileCreate blind", res)
	}
}

// Inside a pid namespace, a helper whose host pid is not learned is never
// released; the other sources are inconclusive. The exec source is still
// judged by the helper's first exec, so a detached exec program is found.
func TestCanaryUnidentifiedHelper(t *testing.T) {
	c := &Canary{AuroraPid: uint32(os.Getpid()) + 100000}
	if _, ok := c.helperHostPid(1234, 50*time.Millisecond); ok {
		t.Fatal("host pid reported known without an exec event")
	}

	// Exec reader caught up, first exec never arrived: exec is blind.
	res := c.unidentified(seenRun(), allCanarySources, time.Now(), 10*time.Millisecond, time.Second, caughtUp, nil)
	if !slices.Equal(res.Missing, []string{SourceProcessExec}) || len(res.Inconclusive) != 3 {
		t.Fatalf("got %+v", res)
	}
	if !strings.Contains(res.Inconclusive[SourceFileCreate], "could not be identified") {
		t.Fatalf("cause = %q", res.Inconclusive[SourceFileCreate])
	}

	// The first exec arrives late (reader was behind): exec passes, the
	// others are inconclusive, and the helper's late events stay hidden.
	learn := &canaryRun{seen: map[string]bool{}}
	c.mu.Lock()
	c.spawning, c.spawnPid, c.learn = true, 0, learn
	c.mu.Unlock()
	c.active.Store(true)
	f := enrichment.DataFieldsMap{}
	f.AddField("ParentProcessId", "100")
	f.AddField("CommandLine", "aurora "+CanaryArg)
	c.AuroraPid = 100
	if !c.Observe(&fakeEvt{src: SourceProcessExec, pid: 4242, fields: f}) {
		t.Fatal("helper's first exec leaked")
	}
	res = c.unidentified(learn, allCanarySources, time.Now(), 10*time.Millisecond, time.Second, caughtUp, nil)
	if len(res.Missing)+len(res.Lagging) != 0 || len(res.Inconclusive) != 3 ||
		!strings.Contains(res.Inconclusive[SourceAudit], "identified too late") {
		t.Fatalf("got %+v", res)
	}
	c.finish(0)
	g := enrichment.DataFieldsMap{}
	g.AddField("SYSCALL", "read")
	if !c.Observe(&fakeEvt{src: SourceAudit, pid: 4242, fields: g}) {
		t.Fatal("late event of the unreleased helper leaked")
	}
}

// Inside a pid namespace without the exec source the helper cannot be
// identified at all: inconclusive, and nothing is spawned.
func TestCanaryNamespaceWithoutExecIsInconclusive(t *testing.T) {
	c := &Canary{AuroraPid: uint32(os.Getpid()) + 100000}
	res, err := c.Check([]string{SourceFileCreate, SourceNetConnect}, time.Second, time.Second, caughtUp, nil)
	if err != nil || len(res.Missing) != 0 || len(res.Inconclusive) != 2 {
		t.Fatalf("got %+v, %v", res, err)
	}
}

func TestCanaryCreateFallbackAndSymlinkSafety(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	ok := filepath.Join(dir, "ok")
	if err := os.Mkdir(ok, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := canaryCreate([]string{missing, ok}, ".aurora-canary-x"); err != nil {
		t.Fatalf("fallback not used: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(ok, ".aurora-canary-x")); !os.IsNotExist(err) {
		t.Fatal("probe file not removed")
	}
	err := canaryCreate([]string{missing, missing + "2"}, ".aurora-canary-x")
	if err == nil || !strings.Contains(err.Error(), missing+": no such file or directory") ||
		!strings.Contains(err.Error(), missing+"2: ") || strings.Contains(err.Error(), ".aurora-canary-x") {
		t.Fatalf("err = %v", err)
	}
	// A planted symlink is never followed.
	target := filepath.Join(dir, "target")
	if err := os.Symlink(target, filepath.Join(ok, ".aurora-canary-y")); err != nil {
		t.Fatal(err)
	}
	if err := canaryCreate([]string{ok}, ".aurora-canary-y"); err == nil {
		t.Fatal("created through a symlink")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("symlink target was created")
	}
}

func TestCanaryProbeDirsEnv(t *testing.T) {
	got := canaryProbeDirs("/run/aurora-linux" + string(filepath.ListSeparator) + "relative" +
		string(filepath.ListSeparator) + "/tmp/")
	if !slices.Equal(got, []string{"/run/aurora-linux", "/tmp"}) {
		t.Fatalf("dirs = %v", got)
	}
	if got := canaryProbeDirs(""); len(got) != 1 || !filepath.IsAbs(got[0]) {
		t.Fatalf("default = %v", got)
	}
}

// The helper reports every action, each on its own line.
func TestRunCanaryActionsReport(t *testing.T) {
	var out bytes.Buffer
	runCanaryActions(&out, "0123456789abcdef", []string{filepath.Join(t.TempDir(), "missing"), t.TempDir()})
	rep := parseCanaryReport(out.Bytes())
	for act := range canaryActionText {
		if !rep.done[act] && rep.failed[act] == "" {
			t.Errorf("action %s not reported:\n%s", act, out.String())
		}
	}
	if !rep.done[actExec] || !rep.done[actCreate] {
		t.Fatalf("report:\n%s", out.String())
	}
	if runtime.GOOS == "linux" && !rep.done[actSysinfo] {
		t.Fatalf("sysinfo failed:\n%s", out.String())
	}
}

func TestCappedBuffer(t *testing.T) {
	b := &cappedBuffer{max: 4}
	if n, err := b.Write([]byte("abcdef")); n != 6 || err != nil {
		t.Fatal("write must never fail")
	}
	_, _ = b.Write([]byte("gh"))
	if string(b.Bytes()) != "abcd" {
		t.Fatalf("got %q", b.Bytes())
	}
}
