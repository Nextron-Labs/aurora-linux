package ebpf

import (
	"bufio"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Nextron-Labs/aurora-linux/lib/profiling"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// BPFObjectIDs are kernel IDs of BPF objects owned by Aurora.
type BPFObjectIDs struct {
	Programs []uint32
	Maps     []uint32
	Links    []uint32
}

func (ids *BPFObjectIDs) Merge(o BPFObjectIDs) {
	ids.Programs = append(ids.Programs, o.Programs...)
	ids.Maps = append(ids.Maps, o.Maps...)
	ids.Links = append(ids.Links, o.Links...)
}

// named reports whether a BPF_*_GET_FD_BY_ID command with this ID is about one
// of these objects. Programs, maps and links are numbered separately.
func (ids *BPFObjectIDs) named(cmd, id uint32) bool {
	switch cmd {
	case 13: // BPF_PROG_GET_FD_BY_ID
		return slices.Contains(ids.Programs, id)
	case 14: // BPF_MAP_GET_FD_BY_ID
		return slices.Contains(ids.Maps, id)
	case 30: // BPF_LINK_GET_FD_BY_ID
		return slices.Contains(ids.Links, id)
	}
	return false
}

// objectSet is a set of BPF programs, maps and links Aurora created.
type objectSet struct {
	programs []namedProgram
	maps     []*ebpf.Map
	links    []link.Link
}

type namedProgram struct {
	name string
	prog *ebpf.Program
}

func (s *objectSet) addProgram(name string, p *ebpf.Program) {
	if p != nil {
		s.programs = append(s.programs, namedProgram{name, p})
	}
}

func (s *objectSet) addMaps(ms ...*ebpf.Map) {
	for _, m := range ms {
		if m != nil {
			s.maps = append(s.maps, m)
		}
	}
}

func (s *objectSet) addLinks(links ...link.Link) {
	for _, l := range links {
		if l != nil {
			s.links = append(s.links, l)
		}
	}
}

// addCollection adds a collection's programs and maps. suffix tells its
// programs apart from those with the same name in another collection.
func (s *objectSet) addCollection(c *ebpf.Collection, suffix string) {
	if c == nil {
		return
	}
	for name, p := range c.Programs {
		s.addProgram(name+suffix, p)
	}
	for _, m := range c.Maps {
		s.addMaps(m)
	}
}

// ids returns the kernel IDs of the objects.
func (s *objectSet) ids() BPFObjectIDs {
	var ids BPFObjectIDs
	for _, p := range s.programs {
		if info, err := p.prog.Info(); err == nil {
			if id, ok := info.ID(); ok {
				ids.Programs = append(ids.Programs, uint32(id))
			}
		}
	}
	for _, m := range s.maps {
		if info, err := m.Info(); err == nil {
			if id, ok := info.ID(); ok {
				ids.Maps = append(ids.Maps, uint32(id))
			}
		}
	}
	for _, l := range s.links {
		if info, err := l.Info(); err == nil {
			ids.Links = append(ids.Links, uint32(info.ID))
		}
	}
	return ids
}

// mapBytes returns the kernel memory of the maps. Collections share some maps,
// which count once.
func (s *objectSet) mapBytes() uint64 {
	var total uint64
	seen := map[ebpf.MapID]bool{}
	for _, m := range s.maps {
		info, err := m.Info()
		if err != nil {
			continue
		}
		if id, ok := info.ID(); ok {
			if seen[id] {
				continue
			}
			seen[id] = true
		}
		if n, ok := info.Memlock(); ok {
			total += n
		}
	}
	return total
}

// runTimes returns how often and how long each program ran, by name. The
// kernel counts only while MeasureRunTimes is on.
func (s *objectSet) runTimes() []profiling.BPFProgram {
	var out []profiling.BPFProgram
	for _, p := range s.programs {
		st, err := p.prog.Stats()
		if err != nil {
			continue
		}
		out = append(out, profiling.BPFProgram{
			Name: p.name, Runs: st.RunCount, RunNanoseconds: uint64(st.Runtime.Nanoseconds()),
		})
	}
	slices.SortFunc(out, func(a, b profiling.BPFProgram) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Usage returns the memory of the eBPF maps of the listener and, if it isn't
// nil, the tamper sensor, and with runTimes the run times of their programs.
func Usage(l *Listener, sensor *TamperSensor, runTimes bool) profiling.BPF {
	set := l.objects()
	if sensor != nil {
		set.addCollection(sensor.mon, "")
		set.addCollection(sensor.lsm, " (lsm)")
	}
	u := profiling.BPF{MapBytes: set.mapBytes()}
	if runTimes {
		u.Programs = set.runTimes()
	}
	return u
}

// MeasureRunTimes makes the kernel measure the run time of all eBPF programs
// on the host until the returned function is called or Aurora exits. It costs
// two clock reads per program run. Needs Linux 5.8 and CAP_SYS_ADMIN.
func MeasureRunTimes() (stop func(), err error) {
	const bpfStatsRunTime = 0 // BPF_STATS_RUN_TIME
	c, err := ebpf.EnableStats(bpfStatsRunTime)
	if err != nil {
		return nil, err
	}
	return func() { _ = c.Close() }, nil
}

// OwnObjects returns the IDs of every BPF program, map and link the listener
// created.
func (l *Listener) OwnObjects() BPFObjectIDs {
	set := l.objects()
	return set.ids()
}

// objects returns every BPF program, map and link the listener created.
func (l *Listener) objects() objectSet {
	var s objectSet
	// bpf2go objects: listed explicitly (compile-checked) — their embedded
	// Programs/Maps structs have unexported types, so reflection cannot be
	// used to enumerate them.
	if o := l.execObjs; o != nil {
		s.addProgram("trace_sched_process_exec", o.TraceSchedProcessExec)
		s.addMaps(o.Events, o.LostEvents, o.SelfPids)
	}
	s.addCollection(l.fileColl, "")
	s.addLinks(l.fileLinks...)
	if o := l.netObjs; o != nil {
		s.addProgram("trace_inet_sock_set_state", o.TraceInetSockSetState)
		s.addMaps(o.NetEvents, o.NetLostEvents, o.NetConfig, o.SelfPids)
	}
	if o := l.bpfObjs; o != nil {
		s.addProgram("trace_sys_enter_bpf", o.TraceSysEnterBpf)
		s.addProgram("trace_sys_exit_bpf", o.TraceSysExitBpf)
		s.addMaps(o.BpfArgs, o.BpfEvents, o.BpfLostEvents, o.SelfPids)
	}
	s.addCollection(l.auditColl, "")
	s.addCollection(l.hookColl, "")
	s.addCollection(l.scColl, "")
	s.addCollection(l.exeColl, "")
	s.addLinks(l.execLink, l.netLink, l.bpfEnter, l.bpfExit, l.exeLink)
	s.addCollection(l.netAcceptColl, "")
	s.addLinks(l.netAcceptLink)
	s.addLinks(l.auditLinks...)
	s.addLinks(l.hookLinks...)
	return s
}

// ControlFileKeys returns the inodes of files that can kill, freeze or
// starve Aurora: its cgroup v2 control files and its OOM score.
func ControlFileKeys() []hookInodeKey {
	mt := loadMountTable()
	var paths []string
	if cg := ownCgroupDir(); cg != "" {
		for _, f := range []string{
			"cgroup.kill", "cgroup.freeze", "cgroup.procs", "cgroup.threads", "cgroup.type",
			"cgroup.subtree_control", "cgroup.max.depth", "cgroup.max.descendants",
			"memory.max", "memory.high", "memory.oom.group", "cpu.max", "cpu.weight",
			"cpu.idle", "pids.max", "io.max", "io.weight",
		} {
			paths = append(paths, path.Join(cg, f))
		}
	}
	paths = append(paths, "/proc/self/oom_score_adj", "/proc/self/oom_adj")
	var keys []hookInodeKey
	for _, p := range paths {
		if k, ok := inodeKeyFor(p, mt); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

// ownCgroupDir returns Aurora's cgroup v2 directory under /sys/fs/cgroup.
func ownCgroupDir() string {
	f, err := os.Open("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "0::"); ok {
			dir := path.Join("/sys/fs/cgroup", rest)
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				return dir
			}
		}
	}
	return ""
}
