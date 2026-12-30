package ebpf

import (
	"os"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// processRef identifies the process behind an event other than its exec, and
// the program it ran at that time.
type processRef struct {
	l         *Listener
	pid, ppid uint32
	startNs   uint64
	execID    uint64    // 0 = unknown (syscall tracepoints)
	exe       string    // "" = unknown
	ns        uint64    // when the event was made: kernel clock,
	ts        time.Time // and wall time
	queued    bool      // the event of the exec execID had yet to be handled
}

// processBehind identifies the process of a file, network or BPF event.
func (l *Listener) processBehind(pid, ppid uint32, startNs, execID, ns uint64, ts time.Time) *processRef {
	r := &processRef{l: l, pid: pid, ppid: ppid, startNs: startNs, ns: ns, ts: ts}
	r.exe, r.execID, r.queued = l.programOf(pid, ppid, startNs, execID)
	return r
}

// withProcess lets alerts on the records of one event name the process's
// command line and parent (AlertFields).
func (l *Listener) withProcess(events []provider.Event, p *auditProc, startNs, execID, ns uint64) {
	if len(events) == 0 {
		return
	}
	ref := &processRef{l: l, pid: p.pid, ppid: p.ppid, startNs: startNs, execID: execID, exe: p.exe, ns: ns, ts: p.ts}
	for _, e := range events {
		if ev, ok := e.(*ebpfEvent); ok {
			ev.proc = ref
		}
	}
}

// AlertFields returns what an event other than an exec leaves out (the
// provider.AlertFielder interface): the process's command line and parent,
// named as in process_creation events, the audit rule behind the key of an
// auditd-shaped record, and the file a mknod call creates. They are not event
// fields: looking them up for every event would cost too much, real auditd
// records don't have them, the auditd rules' keyword lists search every field
// of a record, and filename IOCs would match a command line again with every
// file the process creates.
func (e *ebpfEvent) AlertFields() map[string]string {
	if e.id.EventID == EventIDProcessCreation {
		return nil
	}
	out := make(map[string]string, 4)
	add := func(key, value string) {
		if value != "" {
			out[key] = value
		}
	}
	add("audit_rule", e.ruleText())
	if e.newNode != nil {
		add("name", e.newNode.path)
		add("file_type", e.newNode.fileType)
	}
	if e.proc != nil {
		cmdline, parentImage, parentCmdline := e.proc.resolve()
		add("CommandLine", cmdline)
		add("ParentImage", parentImage)
		add("ParentCommandLine", parentCmdline)
	}
	return out
}

// newNode is the file a mknod call creates. auditd names it on a PATH record,
// but the Sigma rule matches the SYSCALL record, which doesn't.
type newNode struct {
	path     string
	fileType string
}

// newNodeFromHook returns the file of a hookOpMknodSpecial event. If the
// kernel's walk stopped before the root, the start of the path is unknown and
// the path begins with "...".
func newNodeFromHook(raw *bpfHookEvent) *newNode {
	p := boundedStr(raw.Path[:], raw.PathLen)
	if p != "" && raw.Flags&hookFlagPath1Partial != 0 {
		p = "..." + p
	}
	return &newNode{path: p, fileType: fileTypeName(raw.Mode)}
}

// newNodeFromSyscall is the same for the mknod tracepoints, whose events have
// the mode in Flags.
func newNodeFromSyscall(raw *bpfAuditEvent) *newNode {
	return &newNode{
		path:     auditPathName(raw.Pid, cstr(raw.Path[:], int(raw.PathLen)), raw.Dfd),
		fileType: fileTypeName(raw.Flags),
	}
}

// fileTypeName names the file type bits of a mode, "" if they are none that
// mknod(2) accepts.
func fileTypeName(mode uint32) string {
	switch mode & syscall.S_IFMT {
	case syscall.S_IFIFO:
		return "fifo"
	case syscall.S_IFCHR:
		return "character device"
	case syscall.S_IFBLK:
		return "block device"
	case syscall.S_IFSOCK:
		return "socket"
	case syscall.S_IFREG, 0: // mknod(2): no type means a regular file
		return "regular file"
	}
	return ""
}

// ruleText returns the rule that set the record's key, in auditctl syntax:
// the watch that matched, or a rule on the syscall.
func (e *ebpfEvent) ruleText() string {
	key := e.fields.Value("key").String
	if key == "" || e.auditRule != "" {
		return e.auditRule
	}
	return "-a always,exit -S " + e.fields.Value("SYSCALL").String + " -k " + key
}

// resolve returns the command line the process had when the record was made,
// and its parent. The cache and /proc are keyed by pid, so both are used only
// if they are about the same process (start time) and the same program: a
// missing value is better than another process's.
func (r *processRef) resolve() (cmdline, parentImage, parentCmdline string) {
	if r.startNs == 0 {
		return "", "", ""
	}
	info, sameProgram := r.cached()
	if info != nil {
		parentImage, parentCmdline = info.ParentImage, info.ParentCommandLine
	} else {
		// Aurora did not see it exec: the process is older than Aurora or
		// was forked without an exec.
		parentImage, parentCmdline = r.l.parentOf(r.ppid, r.startNs)
	}
	if sameProgram {
		return info.CommandLine, parentImage, parentCmdline
	}
	if cmdline = r.procCmdline(); cmdline == "" {
		// A forked child has its parent's command line until it execs.
		if p := r.l.forkedFrom(r.ppid, r.startNs, r.execID); p != nil && p.Image == r.exe {
			cmdline = p.CommandLine
		}
	}
	return cmdline, parentImage, parentCmdline
}

const (
	// execWait is the longest an alert waits for its process's exec event.
	execWait = 50 * time.Millisecond
	// All alerts together wait at most a tenth of the time, after a first
	// half second. IOC alerts have no rate limit, and an alert that waits
	// holds up the events behind it.
	execWaitRate  = 100 * time.Millisecond
	execWaitBurst = 500 * time.Millisecond
)

func newWaitBudget() *rate.Limiter {
	return rate.NewLimiter(rate.Limit(execWaitRate.Microseconds()), int(execWaitBurst.Microseconds()))
}

// cached returns the cache entry of the process (nil if there is none) and
// whether it is about the program that made the record, not one the process
// exec'd before or since. What a process does right after its exec can be
// handled before the exec event itself, which has its own reader; while that
// reader is behind the record, wait for it, within the budget.
func (r *processRef) cached() (info *enrichment.ProcessInfo, sameProgram bool) {
	if r.l.correlator == nil {
		return nil, false
	}
	execs := r.l.progress(progExec)
	start := time.Now()
	wait := execWait
	if b := r.l.waitBudget; b != nil {
		if b.Tokens() < float64(execWait.Microseconds()) {
			wait = 0
		}
		defer func() { b.ReserveN(time.Now(), int(min(time.Since(start), execWait).Microseconds())) }()
	}
	for {
		caughtUp := execs.avail.Load() == nil // no exec reader
		if !caughtUp {
			caughtUp, _, _ = execs.settledSnapshot(r.ts)
		}
		info = r.l.correlator.Lookup(r.pid)
		if info != nil && info.StartNs != r.startNs {
			info = nil // another process with this pid
		}
		if info != nil {
			if r.execID != 0 && info.ExecID != 0 {
				sameProgram = r.execID == info.ExecID
			} else {
				// The last exec up to the record, if none is still queued.
				sameProgram = info.ExecNs == r.ns || (caughtUp && info.ExecNs < r.ns)
			}
		}
		// In "cmd > file" the exec comes after the event, so its own event can
		// still be queued when the reader is past this one.
		expected := r.queued && (info == nil || info.ExecID < r.execID)
		if sameProgram || (caughtUp && !expected) || time.Since(start) >= wait {
			return info, sameProgram
		}
		time.Sleep(time.Millisecond)
	}
}

func (r *processRef) procCmdline() string {
	if r.exe == "" || !r.l.procHasHostPIDs() {
		return ""
	}
	raw, ok := readCmdlineIfSame(r.pid, r.startNs)
	if !ok {
		return ""
	}
	if exe, err := readExeLink(r.pid); err != nil || exe != r.exe {
		return ""
	}
	cmdline, _ := joinCmdline(raw)
	return cmdline
}

// parentOf returns the image and command line of the process with pid ppid,
// the parent of a process that started at childStartNs. A pid can be reused,
// and a process that never exec'd has no cache entry of its own, so the entry
// found under its pid may be a previous owner's. While the parent runs, its
// start time in /proc decides; after it exited, an entry that started later
// than the child is rejected.
func (l *Listener) parentOf(ppid uint32, childStartNs uint64) (image, cmdline string) {
	var startTicks uint64
	running := false
	if l.procHasHostPIDs() {
		startTicks, running = readStartTicks(ppid)
	}
	if l.correlator != nil {
		if info := l.correlator.Lookup(ppid); info != nil {
			same := true
			switch {
			case info.StartNs == 0: // start time unknown
			case running:
				same = startMatches(startTicks, info.StartNs)
			case childStartNs != 0:
				same = info.StartNs <= childStartNs
			}
			if same {
				image, cmdline = info.Image, info.CommandLine
			}
		}
	}
	if !running || (childStartNs != 0 && startedAfter(startTicks, childStartNs)) {
		return image, cmdline
	}
	if image == "" {
		image, _ = readExeLink(ppid)
	}
	if cmdline == "" {
		if raw, err := readCmdline(ppid); err == nil {
			cmdline, _ = joinCmdline(raw)
		}
	}
	return image, cmdline
}

// procHasHostPIDs reports whether the pids BPF reports (root pid namespace)
// are the ones in Aurora's /proc. They are not in a container without
// --pid=host.
func (l *Listener) procHasHostPIDs() bool {
	return l.selfPID == 0 || l.selfPID == uint32(os.Getpid())
}
