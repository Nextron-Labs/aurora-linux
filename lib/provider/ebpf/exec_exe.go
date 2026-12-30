package ebpf

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

// execExeInfo mirrors struct exe_info in exec_exe.c.
type execExeInfo struct {
	StartNs uint64
	ExecID  uint64
	Len     uint32
	Pad     uint32
	Path    [execExePathBytes]byte
}

// initExecExe loads the optional in-kernel exe path resolver. Failure only
// means Image falls back to /proc/PID/exe.
func (l *Listener) initExecExe() {
	spec, err := loadExecExe()
	if err != nil {
		return
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.WithError(err).Debug("In-kernel exe path resolver unavailable (needs bpf_loop, kernel 5.17+)")
		return
	}
	lnk, err := link.Tracepoint("sched", "sched_process_exec", coll.Programs["exec_exe_path"], nil)
	if err != nil {
		coll.Close()
		return
	}
	l.exeColl, l.exeLink = coll, lnk
}

// kernelExe returns the image path the kernel recorded at the last exec of the
// process (pid, startNs), and that exec's ID. "" if unknown, or if the exec
// reader has handled the exec (forgetKernelExe): the correlator then has it.
func (l *Listener) kernelExe(pid uint32, startNs uint64) (image string, execID uint64) {
	if l.exeColl == nil {
		return "", 0
	}
	var info execExeInfo
	if err := l.exeColl.Maps["exe_paths"].Lookup(pid, &info); err != nil || info.StartNs != startNs {
		return "", 0
	}
	return boundedStr(info.Path[:], info.Len), info.ExecID
}

// forgetKernelExe drops the record of an exec that has been handled. If the
// process has exec'd again meanwhile, the record is about that exec and stays.
func (l *Listener) forgetKernelExe(pid uint32, startNs, execID uint64) {
	if l.exeColl == nil {
		return
	}
	m := l.exeColl.Maps["exe_paths"]
	var info execExeInfo
	if err := m.LookupAndDelete(pid, &info); err == nil && (info.StartNs != startNs || info.ExecID != execID) {
		_ = m.Update(pid, &info, ebpf.UpdateNoExist)
	}
}

// programOf returns the image of the program that the process (pid, startNs)
// ran when its exec ID was execID, and the ID of the exec that started it. If
// that program is no longer known, it is the one the process exec'd next: in
// "cmd > file", the shell's child opens the file and then becomes cmd. queued
// means that the event of that exec has not been handled yet.
//
// Short-lived processes are often gone from /proc by the time userland reads
// an event, so /proc is asked only about processes Aurora did not see exec.
func (l *Listener) programOf(pid, ppid uint32, startNs, execID uint64) (image string, exec uint64, queued bool) {
	cached := func() *enrichment.ProcessInfo {
		if l.correlator == nil {
			return nil
		}
		// An older exec means that its reader is behind this event.
		if info := l.correlator.Lookup(pid); info != nil && info.StartNs == startNs && info.ExecID >= execID && info.Image != "" {
			return info
		}
		return nil
	}
	if info := cached(); info != nil && info.ExecID == execID {
		return info.Image, info.ExecID, false
	}
	if image := l.procExes.program(pid, startNs, execID); image != "" {
		return image, execID, false
	}
	if image, exec := l.kernelExe(pid, startNs); image != "" && exec >= execID {
		return image, exec, true
	}
	// Again: the exec reader may just have moved it from there to here.
	if info := cached(); info != nil {
		return info.Image, info.ExecID, false
	}
	forked := l.forkedFrom(ppid, startNs, execID)
	if ticks, ok := readStartTicks(pid); ok && startMatches(ticks, startNs) {
		if image, _ := readExeLink(pid); image != "" {
			if forked != nil && forked.Image != image {
				// It is in the middle of an exec: /proc names the new
				// program before the kernel reports the exec.
				return image, execID + 1, true
			}
			l.procExes.put(pid, procIdentity{startNs: startNs, execID: execID, exe: image})
			return image, execID, false
		}
	}
	if forked != nil {
		return forked.Image, execID, false
	}
	return "", execID, false
}

// forkedFrom returns the cache entry of the parent ppid if a process that
// started at startNs and has the exec ID execID still runs its parent's
// program, as the subshell in "(echo x > file)" does: a child starts with its
// parent's exec ID, and every exec raises it.
func (l *Listener) forkedFrom(ppid uint32, startNs, execID uint64) *enrichment.ProcessInfo {
	if l.correlator == nil || execID == 0 {
		return nil
	}
	info := l.correlator.Lookup(ppid)
	// The parent must not have exec'd since the fork. ExecNs doesn't count
	// the time the host was suspended and startNs does, so on such a host a
	// later exec can pass.
	if info == nil || info.ExecID != execID || info.ExecNs > startNs {
		return nil
	}
	return info
}
