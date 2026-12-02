package ebpf

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// Canary helper protocol (argv[1]):
//
//	CanaryArg       stage 1: wait for "go" on stdin, then re-exec as stage 2
//	CanaryStage2Arg stage 2: exercise the sensors, report each action on
//	                stdout ("<action> ok" or "<action> fail <reason>"), exit
//
// The helper is identified only by its pid, which Aurora registers before
// releasing it; the re-exec makes its exec event happen after registration.
// No content (argv, file names) is used to recognise canary events, so
// other processes cannot get their events hidden by imitating the canary.
const (
	CanaryArg       = "__aurora_canary__"
	CanaryStage2Arg = "__aurora_canary_stage2__"
	canaryNonceEnv  = "AURORA_CANARY_NONCE"
	// canaryDirsEnv lists the directories (filepath.ListSeparator) in which
	// the helper tries, in order, to create its probe file.
	canaryDirsEnv = "AURORA_CANARY_DIRS"

	canaryNetPort       = 9
	canaryHelperTimeout = 5 * time.Second
	// canaryPidWait bounds the wait for the helper's host pid inside a pid
	// namespace (learned from its first exec event).
	canaryPidWait = 2 * time.Second
	// canaryGrace keeps suppressing late events of the helper (they can
	// arrive from another ring after the round ended).
	canaryGrace = 3 * time.Second
	// canaryReportMax caps what is read from the helper's stdout.
	canaryReportMax = 4096
)

// Canary actions as the helper reports them, and the source each proves.
const (
	actExec    = "exec"
	actSysinfo = "sysinfo"
	actCreate  = "create"
	actConnect = "connect"
)

var canaryActionOf = map[string]string{
	SourceProcessExec: actExec,
	SourceAudit:       actSysinfo,
	SourceFileCreate:  actCreate,
	SourceNetConnect:  actConnect,
}

var canaryActionText = map[string]string{
	actExec:    "re-execute itself",
	actSysinfo: "call sysinfo",
	actCreate:  "create its probe file",
	actConnect: fmt.Sprintf("connect to 127.0.0.1:%d", canaryNetPort),
}

// Canary periodically runs a harmless helper process that exec's, calls
// sysinfo(2), creates a file and connects to 127.0.0.1:9, then verifies that
// the corresponding events arrive. A source that stays silent although the
// helper performed its action has been blinded (detached program, altered
// hook, ...). A source whose action could not be performed (or whose helper
// could not be identified) is inconclusive, never blind.
type Canary struct {
	// AuroraPid is Aurora's pid as the kernel reports it in events (host
	// pid namespace). While a helper is being spawned (before its pid is
	// known), exec events whose parent is Aurora are the helper's first
	// exec and are hidden.
	AuroraPid uint32
	// ProbeDirs are the directories in which the helper tries, in order, to
	// create its probe file. Empty: os.TempDir().
	ProbeDirs []string

	mu       sync.Mutex
	spawning bool
	spawnPid uint32     // host pid of the helper, learned from its first exec
	learn    *canaryRun // while spawning: seen[exec] once spawnPid is learned
	run      *canaryRun
	// active is the lock-free fast path of Observe: almost always false.
	active atomic.Bool
	// pid and deadline of the previous round's helper (grace period).
	lastPid   uint32
	lastUntil time.Time
}

type canaryRun struct {
	pid  uint32
	seen map[string]bool
}

// classify reports which source an event from the helper proves alive.
func classify(e provider.Event) (string, bool) {
	switch e.Source() {
	case SourceProcessExec:
		// Either exec of the helper: its start (stage 1) or its re-exec.
		return SourceProcessExec, true
	case SourceFileCreate:
		return SourceFileCreate, true
	case SourceNetConnect:
		return SourceNetConnect, e.Value("DestinationPort").String == strconv.Itoa(canaryNetPort)
	case SourceAudit:
		return SourceAudit, e.Value("SYSCALL").String == "sysinfo"
	}
	return "", false
}

// Observe must see every event first. It returns true if the event was
// produced by the canary helper and must not be processed further.
func (c *Canary) Observe(e provider.Event) bool {
	if !c.active.Load() {
		return false
	}
	pid := e.Process()
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.run; r != nil && pid == r.pid && pid != 0 {
		if src, ok := classify(e); ok {
			r.seen[src] = true
		}
		return true
	}
	if pid != 0 && pid == c.lastPid && time.Now().Before(c.lastUntil) {
		return true
	}
	if c.spawning && c.AuroraPid != 0 && eventParent(e) == c.AuroraPid {
		if e.Source() == SourceProcessExec && c.spawnPid == 0 {
			c.spawnPid = pid
			if c.learn != nil {
				c.learn.seen[SourceProcessExec] = true
			}
		}
		return true
	}
	return false
}

// inPidNamespace reports whether Aurora's own pid differs from the pid kernel
// events report for it.
func (c *Canary) inPidNamespace() bool {
	return c.AuroraPid != 0 && c.AuroraPid != uint32(os.Getpid())
}

// helperHostPid returns the helper's pid as kernel events report it. In the
// host pid namespace that is the pid Aurora sees; inside a container it
// differs, and is learned from the helper's first exec (parent = Aurora).
// ok is false if it was not learned within wait.
func (c *Canary) helperHostPid(nsPid uint32, wait time.Duration) (pid uint32, ok bool) {
	if !c.inPidNamespace() {
		return nsPid, true
	}
	deadline := time.Now().Add(wait)
	for {
		c.mu.Lock()
		p := c.spawnPid
		c.mu.Unlock()
		if p != 0 {
			return p, true
		}
		if !time.Now().Before(deadline) {
			return 0, false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// eventParent returns the parent pid of an exec-related event (0 if none).
func eventParent(e provider.Event) uint32 {
	v := e.Value("ParentProcessId").String
	if v == "" {
		v = e.Value("ppid").String
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// ProgressFunc reports whether a source's reader has processed everything
// that entered its ring before since (see Listener.SourceProgress).
type ProgressFunc func(source string, since time.Time) (settled, definitive bool, token uint64)

// CanaryResult is the outcome of one round.
type CanaryResult struct {
	// Missing sources: the helper performed the action, the reader caught
	// up past the helper's events and none of them arrived. The source is
	// blind.
	Missing []string
	// Lagging sources: no canary event yet, but the reader is still
	// draining older events (overloaded host or slow consumers).
	Lagging []string
	// Inconclusive maps the sources this round could not verify to the
	// reason: the helper could not perform the action (e.g. the probe file
	// could not be created), died before reporting it, or could not be
	// identified. This is no evidence of blinding.
	Inconclusive map[string]string
}

const (
	// canarySettleMargin: an event this much younger than the helper's
	// exit proves its reader is past the helper's events (ring order and
	// clock skew between the ring's producers).
	canarySettleMargin = 250 * time.Millisecond
	// canaryIdleConfirm: an idle, empty ring must stay so (no progress)
	// this long before its silence counts.
	canaryIdleConfirm = 300 * time.Millisecond
)

// Check runs one canary round for the given sources. A source missing its
// canary event after timeout is reported Missing only once the helper
// reported its action done and the reader has provably caught up; a reader
// still behind after maxBacklog is reported Lagging instead. progress may be
// nil (no backlog awareness). Closing stop aborts the round (shutdown); the
// result is then empty.
func (c *Canary) Check(sources []string, timeout, maxBacklog time.Duration, progress ProgressFunc,
	stop <-chan struct{}) (CanaryResult, error) {
	if c.inPidNamespace() && !slices.Contains(sources, SourceProcessExec) {
		return inconclusive(sources, "inside a pid namespace the canary helper can only be identified "+
			"through the process exec source, which is not active"), nil
	}
	var nb [8]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return CanaryResult{}, err
	}
	nonce := hex.EncodeToString(nb[:])

	// /proc/self/exe keeps working if the binary was replaced or deleted on
	// disk.
	cmd := exec.Command("/proc/self/exe", CanaryArg)
	cmd.Env = []string{
		canaryNonceEnv + "=" + nonce,
		canaryDirsEnv + "=" + strings.Join(c.probeDirs(), string(filepath.ListSeparator)),
	}
	setPdeathsig(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return CanaryResult{}, err
	}
	report := &cappedBuffer{max: canaryReportMax}
	cmd.Stdout = report
	cmd.WaitDelay = time.Second

	// The helper's first exec happens inside Start, before its pid is
	// known: hide Aurora's children's execs until it is registered.
	learn := &canaryRun{seen: map[string]bool{}}
	c.mu.Lock()
	c.spawning, c.spawnPid, c.learn = true, 0, learn
	c.mu.Unlock()
	c.active.Store(true)
	if err := cmd.Start(); err != nil {
		c.mu.Lock()
		c.spawning, c.learn = false, nil
		if c.run == nil && time.Now().After(c.lastUntil) {
			c.active.Store(false)
		}
		c.mu.Unlock()
		return CanaryResult{}, fmt.Errorf("starting canary: %w", err)
	}
	started := time.Now()
	// A stuck helper must never hang the guard (or leak a process).
	var killed atomic.Bool
	watchdog := time.AfterFunc(canaryHelperTimeout, func() {
		if cmd.Process.Kill() == nil {
			killed.Store(true)
		}
	})
	defer watchdog.Stop()

	pid, known := c.helperHostPid(uint32(cmd.Process.Pid), canaryPidWait)
	if !known {
		// Its events could neither be attributed nor hidden: never release
		// it (stage 1 exits on EOF). Only its first exec can still be judged.
		stdin.Close()
		_ = cmd.Wait()
		res := c.unidentified(learn, sources, started, timeout, maxBacklog, progress, stop)
		c.finish(0)
		if stopped(stop) {
			return CanaryResult{}, nil
		}
		return res, nil
	}

	run := &canaryRun{pid: pid, seen: map[string]bool{}}
	c.mu.Lock()
	// The helper's first exec may have arrived while it was spawning.
	run.seen[SourceProcessExec] = learn.seen[SourceProcessExec] && c.spawnPid == pid
	c.run = run
	c.spawning, c.learn = false, nil
	c.mu.Unlock()
	c.active.Store(true)
	defer c.finish(run.pid)

	// Release the helper only after its pid is registered.
	_, _ = stdin.Write([]byte("go\n"))
	stdin.Close()
	waitErr := cmd.Wait()
	// The helper has exited: all its kernel events are in the rings.
	exited := time.Now()
	res := c.verdict(run, sources, parseCanaryReport(report.Bytes()), helperExitCause(waitErr, killed.Load()),
		exited, timeout, maxBacklog, progress, stop)
	if stopped(stop) {
		return CanaryResult{}, nil
	}
	return res, nil
}

// finish ends a round. Late events of the helper (pid, or the pid learned
// while spawning if 0) stay hidden for canaryGrace.
func (c *Canary) finish(pid uint32) {
	c.mu.Lock()
	if pid == 0 {
		pid = c.spawnPid
	}
	c.spawning, c.learn, c.run = false, nil, nil
	c.lastPid, c.lastUntil = pid, time.Now().Add(canaryGrace)
	c.mu.Unlock()
	// Keep the fast path open for the grace period.
	time.AfterFunc(canaryGrace, func() {
		c.mu.Lock()
		if c.run == nil && !c.spawning && !time.Now().Before(c.lastUntil) {
			c.active.Store(false)
		}
		c.mu.Unlock()
	})
}

// verdict classifies a round from the helper's report: sources whose action
// the helper did not report done are inconclusive (with the reason), the
// others are awaited.
//
// The exec source is always awaited. The helper was started, and
// exec.Cmd.Start returns only after its execve succeeded, so an exec event
// is due whatever the helper reports. Killing the helper before it reports
// must not make a blinded exec sensor inconclusive.
func (c *Canary) verdict(run *canaryRun, sources []string, rep canaryReport, helperFailure string, exited time.Time,
	timeout, maxBacklog time.Duration, progress ProgressFunc, stop <-chan struct{}) CanaryResult {
	if rep.done == nil {
		rep.done = map[string]bool{}
	}
	rep.done[actExec] = true
	verify, unverified := rep.split(sources, helperFailure)
	res := c.await(run, verify, exited, timeout, maxBacklog, progress, stop)
	res.Inconclusive = unverified
	return res
}

// unidentified judges a round whose helper's host pid was not learned in
// time (it was never released). Its first exec did happen, so the exec
// source is still judged by whether that event arrives; the other sources
// are inconclusive.
func (c *Canary) unidentified(learn *canaryRun, sources []string, started time.Time, timeout, maxBacklog time.Duration,
	progress ProgressFunc, stop <-chan struct{}) CanaryResult {
	res := c.await(learn, []string{SourceProcessExec}, started, timeout, maxBacklog, progress, stop)
	var cause string
	switch {
	case len(res.Missing) > 0:
		cause = "the canary helper could not be identified: the process exec source delivered no event for its start"
	case len(res.Lagging) > 0:
		cause = "the canary helper could not be identified: process exec events are delayed"
	default:
		cause = fmt.Sprintf("the canary helper was identified too late: process exec events arrived more than %s late",
			canaryPidWait)
	}
	var others []string
	for _, s := range sources {
		if s != SourceProcessExec {
			others = append(others, s)
		}
	}
	res.Inconclusive = inconclusive(others, cause).Inconclusive
	return res
}

func inconclusive(sources []string, cause string) CanaryResult {
	if len(sources) == 0 {
		return CanaryResult{}
	}
	m := make(map[string]string, len(sources))
	for _, s := range sources {
		m[s] = cause
	}
	return CanaryResult{Inconclusive: m}
}

// await waits for the helper's events and classifies the silent sources.
func (c *Canary) await(run *canaryRun, sources []string, exited time.Time, timeout, maxBacklog time.Duration,
	progress ProgressFunc, stop <-chan struct{}) CanaryResult {

	since := exited.Add(canarySettleMargin)
	deadline := exited.Add(timeout)
	giveUp := exited.Add(max(maxBacklog, timeout))
	type idleObs struct {
		token uint64
		at    time.Time
	}
	idle := map[string]idleObs{}
	for {
		var res CanaryResult
		c.mu.Lock()
		var silent []string
		for _, s := range sources {
			if !run.seen[s] {
				silent = append(silent, s)
			}
		}
		c.mu.Unlock()
		now := time.Now()
		if len(silent) == 0 {
			return res
		}
		if now.Before(deadline) {
			if !sleepOrStop(100*time.Millisecond, stop) {
				return CanaryResult{}
			}
			continue
		}
		for _, s := range silent {
			if progress == nil {
				res.Missing = append(res.Missing, s)
				continue
			}
			settled, definitive, token := progress(s, since)
			switch {
			case definitive:
				res.Missing = append(res.Missing, s)
			case settled:
				if o, ok := idle[s]; ok && o.token == token && now.Sub(o.at) >= canaryIdleConfirm {
					res.Missing = append(res.Missing, s)
				} else {
					if !ok || o.token != token {
						idle[s] = idleObs{token, now}
					}
					res.Lagging = append(res.Lagging, s)
				}
			default:
				delete(idle, s)
				res.Lagging = append(res.Lagging, s)
			}
		}
		if len(res.Lagging) == 0 || now.After(giveUp) {
			return res
		}
		if !sleepOrStop(100*time.Millisecond, stop) {
			return CanaryResult{}
		}
	}
}

// canaryReport is what the helper reported about its actions.
type canaryReport struct {
	done   map[string]bool   // action performed
	failed map[string]string // action failed: reason
}

// parseCanaryReport parses the helper's stdout. Unknown lines are ignored;
// a truncated last line counts as missing.
func parseCanaryReport(out []byte) canaryReport {
	r := canaryReport{done: map[string]bool{}, failed: map[string]string{}}
	for len(out) > 0 {
		i := bytes.IndexByte(out, '\n')
		if i < 0 {
			break
		}
		line := string(out[:i])
		out = out[i+1:]
		act, rest, _ := strings.Cut(line, " ")
		if _, known := canaryActionText[act]; !known {
			continue
		}
		status, reason, _ := strings.Cut(rest, " ")
		switch status {
		case "ok":
			r.done[act] = true
		case "fail":
			if reason == "" {
				reason = "unknown error"
			}
			r.failed[act] = reason
		}
	}
	return r
}

// split sorts sources into those whose canary action the helper performed
// (to verify) and those it did not (inconclusive, with the reason).
func (r canaryReport) split(sources []string, helperFailure string) (verify []string, unverified map[string]string) {
	for _, s := range sources {
		act, ok := canaryActionOf[s]
		if !ok || r.done[act] {
			verify = append(verify, s)
			continue
		}
		if unverified == nil {
			unverified = map[string]string{}
		}
		switch {
		case r.failed[act] != "":
			unverified[s] = "the canary could not " + canaryActionText[act] + ": " + r.failed[act]
		case helperFailure != "":
			unverified[s] = helperFailure + " before reporting whether it could " + canaryActionText[act]
		default:
			unverified[s] = "the canary helper did not report whether it could " + canaryActionText[act]
		}
	}
	return verify, unverified
}

// helperExitCause describes an abnormal end of the helper ("" if it exited
// normally).
func helperExitCause(err error, killedByWatchdog bool) string {
	if killedByWatchdog {
		return fmt.Sprintf("the canary helper did not finish within %s and was killed", canaryHelperTimeout)
	}
	if err == nil {
		return ""
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return fmt.Sprintf("the canary helper was killed by signal %d (%s)", int(ws.Signal()), ws.Signal())
		}
		return fmt.Sprintf("the canary helper exited with status %d", ee.ExitCode())
	}
	return "the canary helper failed (" + err.Error() + ")"
}

// cappedBuffer collects up to max bytes and discards the rest (never fails,
// so the helper cannot block on a full pipe).
type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.buf.Bytes())
}

func (c *Canary) probeDirs() []string {
	if len(c.ProbeDirs) > 0 {
		return c.ProbeDirs
	}
	return []string{os.TempDir()}
}

// ActiveSources lists the event sources the listener is delivering and the
// canary can verify.
func (l *Listener) ActiveSources() []string {
	var s []string
	if l.enableExec {
		s = append(s, SourceProcessExec)
	}
	if l.enableFile {
		s = append(s, SourceFileCreate)
	}
	if l.enableNet {
		s = append(s, SourceNetConnect)
	}
	if l.enableAudit {
		s = append(s, SourceAudit)
	}
	return s
}

// RunCanaryChild is executed by the helper process; arg is os.Args[1].
func RunCanaryChild(arg string) error {
	nonce := os.Getenv(canaryNonceEnv)
	if !validNonce(nonce) {
		return errors.New("invalid canary nonce")
	}
	switch arg {
	case CanaryArg:
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "go" {
			return errors.New("canary not released")
		}
		// Re-exec: this exec event happens after Aurora registered our pid.
		return syscall.Exec("/proc/self/exe", []string{"aurora-canary", CanaryStage2Arg}, os.Environ())
	case CanaryStage2Arg:
		runCanaryActions(os.Stdout, nonce, canaryProbeDirs(os.Getenv(canaryDirsEnv)))
		return nil
	}
	return errors.New("unknown canary stage")
}

// runCanaryActions performs the helper's actions. Each is reported on out as
// soon as it is done, so Aurora knows what happened even if the helper is
// killed half-way.
func runCanaryActions(out io.Writer, nonce string, dirs []string) {
	// Stage 2 running proves its exec happened.
	reportCanaryAction(out, actExec, nil)
	reportCanaryAction(out, actSysinfo, canarySysinfo())
	reportCanaryAction(out, actCreate, canaryCreate(dirs, ".aurora-canary-"+nonce))
	reportCanaryAction(out, actConnect, canaryConnect())
}

func reportCanaryAction(out io.Writer, act string, err error) {
	line := act + " ok\n"
	if err != nil {
		line = act + " fail " + strings.Join(strings.Fields(err.Error()), " ") + "\n"
	}
	_, _ = io.WriteString(out, line)
}

// canaryProbeDirs parses canaryDirsEnv; only absolute paths are used.
func canaryProbeDirs(v string) []string {
	var dirs []string
	for _, d := range filepath.SplitList(v) {
		if filepath.IsAbs(d) {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	if len(dirs) == 0 {
		dirs = []string{os.TempDir()}
	}
	return dirs
}

// canaryCreate creates (and removes) the probe file name in the first of dirs
// where that works. O_EXCL|O_NOFOLLOW: a fallback directory such as /tmp is
// world-writable, so never follow a planted symlink as root.
func canaryCreate(dirs []string, name string) error {
	var errs []string
	for _, d := range dirs {
		p := filepath.Join(d, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			errs = append(errs, d+": "+err.Error())
			continue
		}
		f.Close()
		_ = os.Remove(p)
		return nil
	}
	if len(errs) == 0 {
		return errors.New("no probe directory")
	}
	return errors.New(strings.Join(errs, "; "))
}

func validNonce(s string) bool {
	if len(s) != 16 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// stopped reports whether stop is closed.
func stopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// sleepOrStop sleeps for d; it returns false early if stop is closed.
func sleepOrStop(d time.Duration, stop <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stop:
		return false
	case <-t.C:
		return true
	}
}
