package ebpf

import (
	"os"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// processRef identifies the process behind an auditd-shaped record, and the
// program it ran at that time.
type processRef struct {
	l         *Listener
	pid, ppid uint32
	startNs   uint64
	execID    uint64    // 0 = unknown (syscall tracepoints)
	exe       string    // "" = unknown
	ns        uint64    // when the record was made: kernel clock,
	ts        time.Time // and wall time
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

// AlertFields returns what an auditd-shaped record leaves out (the
// provider.AlertFielder interface): the process's command line and parent,
// named as in process_creation events, and the audit rule behind the record's
// key. They are not event fields because real auditd records don't have them
// and the auditd rules' keyword lists search every field of a record.
func (e *ebpfEvent) AlertFields() map[string]string {
	if e.id.EventID != EventIDAuditRecord {
		return nil
	}
	out := make(map[string]string, 4)
	add := func(key, value string) {
		if value != "" {
			out[key] = value
		}
	}
	add("audit_rule", e.ruleText())
	if e.proc != nil {
		cmdline, parentImage, parentCmdline := e.proc.resolve()
		add("CommandLine", cmdline)
		add("ParentImage", parentImage)
		add("ParentCommandLine", parentCmdline)
	}
	return out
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
	if info == nil {
		// Aurora did not see it exec: the process is older than Aurora or
		// was forked without an exec.
		parentImage, parentCmdline = r.l.parentOf(r.ppid, r.startNs)
		return r.procCmdline(), parentImage, parentCmdline
	}
	if sameProgram {
		cmdline = info.CommandLine
	} else {
		cmdline = r.procCmdline()
	}
	return cmdline, info.ParentImage, info.ParentCommandLine
}

// execWait is the longest an alert waits for its process's exec event.
const execWait = 50 * time.Millisecond

// cached returns the cache entry of the process (nil if there is none) and
// whether it is about the program that made the record, not one the process
// exec'd before or since. What a process does right after its exec can be
// handled before the exec event itself, which has its own reader; while that
// reader is behind the record, wait for it. Alerts are rate-limited per rule,
// so this can't hold up the events for long.
func (r *processRef) cached() (info *enrichment.ProcessInfo, sameProgram bool) {
	if r.l.correlator == nil {
		return nil, false
	}
	execs := r.l.progress(progExec)
	deadline := time.Now().Add(execWait)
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
		if sameProgram || caughtUp || time.Now().After(deadline) {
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
