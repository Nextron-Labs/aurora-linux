package ebpf

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// Records for events from audit_hooks.c (fentry on LSM security hooks).

// Operation codes, identical to enum hook_op in audit_hooks.c.
const (
	hookOpOpen uint32 = 101 + iota
	hookOpCreate
	hookOpMknodSpecial
	hookOpMkdir
	hookOpUnlink
	hookOpRmdir
	hookOpRename
	hookOpLink
	hookOpSymlink
	hookOpSetattr
	hookOpTruncate
	hookOpConnect
	hookOpSyslog
	hookOpInitModule
	hookOpFinitModule
	hookOpSysinfo
	hookOpPersonality
	hookOpMemfdCreate
	hookOpDeleteModule
	hookOpSetuid
	hookOpCapset
	hookOpMount
	hookOpListen
	hookOpIoUringSetup
)

// hook_event.flags (HOOK_F_* in aurora_hooks.h)
const (
	hookFlagPath1Partial = 1
	hookFlagPath2Partial = 2
	hookFlagCompat       = 4
)

const hookPathBytes = 512

// bpfHookEvent mirrors struct hook_event in audit_hooks.c.
type bpfHookEvent struct {
	TimestampNs uint64
	StartNs     uint64
	ExecID      uint64
	Op          uint32
	Pid         uint32
	Ppid        uint32
	Uid         uint32
	Gid         uint32
	Euid        uint32
	Egid        uint32
	WatchID     uint32
	WatchID2    uint32
	Access      uint32
	Mode        uint32
	PathLen     uint32
	Path2Len    uint32
	Flags       uint32
	Comm        [16]byte
	Path        [hookPathBytes]byte
	Path2       [hookPathBytes]byte
}

const hookEventSize = 3*8 + 14*4 + 16 + 2*hookPathBytes

func decodeHookEvent(b []byte, e *bpfHookEvent) error {
	if len(b) < hookEventSize {
		return fmt.Errorf("hook event too short: %d < %d", len(b), hookEventSize)
	}
	e.TimestampNs = le.Uint64(b[0:])
	e.StartNs = le.Uint64(b[8:])
	e.ExecID = le.Uint64(b[16:])
	u := func(i int) uint32 { return le.Uint32(b[24+4*i:]) }
	e.Op, e.Pid, e.Ppid, e.Uid, e.Gid, e.Euid, e.Egid = u(0), u(1), u(2), u(3), u(4), u(5), u(6)
	e.WatchID, e.WatchID2, e.Access, e.Mode = u(7), u(8), u(9), u(10)
	e.PathLen, e.Path2Len, e.Flags = u(11), u(12), u(13)
	copy(e.Comm[:], b[80:96])
	copy(e.Path[:], b[96:96+hookPathBytes])
	copy(e.Path2[:], b[96+hookPathBytes:96+2*hookPathBytes])
	return nil
}

// boundedStr returns the kernel string honouring its length; a zero length
// means "no string" (never fall back to the whole buffer).
func boundedStr(b []byte, n uint32) string {
	if n == 0 {
		return ""
	}
	return nullTermStr(b, int(n))
}

var hookSyscallNames = map[uint32]string{
	hookOpOpen: "openat", hookOpCreate: "openat", hookOpMknodSpecial: "mknod",
	hookOpMkdir: "mkdir", hookOpUnlink: "unlink", hookOpRmdir: "rmdir",
	hookOpRename: "rename", hookOpLink: "link", hookOpSymlink: "symlink",
	hookOpSetattr: "chmod", hookOpTruncate: "ftruncate", hookOpConnect: "connect",
	hookOpSyslog: "syslog", hookOpInitModule: "init_module", hookOpFinitModule: "finit_module",
	hookOpSysinfo: "sysinfo", hookOpPersonality: "personality", hookOpMemfdCreate: "memfd_create",
	hookOpDeleteModule: "delete_module", hookOpSetuid: "setuid", hookOpCapset: "capset",
	hookOpMount: "mount", hookOpListen: "listen", hookOpIoUringSetup: "io_uring_setup",
}

// hookPathItem is one PATH record candidate.
type hookPathItem struct {
	kernelPath string
	watchID    uint32
	nameType   string
	access     accessPerm
	partial    bool // the in-kernel walk stopped before the root (legacy kernels)
}

// auditRecordsForHook converts one hook event to auditd-shaped records.
// created receives the names of watched objects that were just created so
// the registry can start watching their inodes.
func auditRecordsForHook(raw *bpfHookEvent, p *auditProc, watches *watchSet, reg *watchRegistry,
	created func(name string)) []provider.Event {

	name, ok := hookSyscallNames[raw.Op]
	if !ok {
		return nil
	}
	p.syscallName = name
	p.syscallNr = 0
	p.compat = raw.Flags&hookFlagCompat != 0

	switch raw.Op {
	case hookOpSysinfo, hookOpMemfdCreate, hookOpDeleteModule:
		return []provider.Event{p.syscallRecord()}
	case hookOpPersonality:
		a := [4]uint64{uint64(raw.Access)}
		p.a = &a
		return []provider.Event{p.syscallRecord()}
	case hookOpConnect:
		ip, port, v6, ok := sockaddrDest(raw.Path[:min(int(raw.PathLen), len(raw.Path))])
		if !ok {
			return nil
		}
		p.key = connectKey(v6)
		rec := p.syscallRecord()
		rec.fields.AddField("daddr", ip)
		rec.fields.AddField("dport", strconv.Itoa(int(port)))
		rec.fields.AddField("saddr", fmt.Sprintf("%x", raw.Path[:min(int(raw.PathLen), len(raw.Path))]))
		return []provider.Event{rec}
	case hookOpSyslog:
		a := [4]uint64{uint64(raw.Access)}
		p.a = &a
		return []provider.Event{p.syscallRecord()}
	case hookOpInitModule, hookOpFinitModule:
		return []provider.Event{p.syscallRecord()}
	case hookOpSetuid:
		p.syscallName = setuidSyscallName(raw.Access)
		p.key = "privilege_escalation"
		a := [4]uint64{uint64(raw.WatchID), uint64(raw.Mode), uint64(raw.WatchID2)}
		p.a = &a
		return []provider.Event{p.syscallRecord()}
	case hookOpCapset:
		p.key = "capability_gain"
		a := [4]uint64{uint64(raw.WatchID2)<<32 | uint64(raw.WatchID)}
		p.a = &a
		return []provider.Event{p.syscallRecord()}
	case hookOpIoUringSetup:
		a := [4]uint64{uint64(raw.Access)}
		p.a = &a
		return []provider.Event{p.syscallRecord()}
	case hookOpListen:
		p.key = "network_listen"
		a := [4]uint64{0, uint64(raw.WatchID)}
		p.a = &a
		rec := p.syscallRecord()
		rec.fields.AddField("lport", strconv.Itoa(int(raw.Access)))
		return []provider.Event{rec}
	case hookOpMount:
		return mountRecords(raw, p)
	}

	var items []hookPathItem
	path1 := boundedStr(raw.Path[:], raw.PathLen)
	path2 := boundedStr(raw.Path2[:], raw.Path2Len)
	partial1 := raw.Flags&hookFlagPath1Partial != 0
	partial2 := raw.Flags&hookFlagPath2Partial != 0
	switch raw.Op {
	case hookOpOpen:
		items = []hookPathItem{{path1, raw.WatchID, "NORMAL", accessPerm(raw.Access), partial1}}
	case hookOpCreate, hookOpMknodSpecial, hookOpMkdir, hookOpSymlink:
		items = []hookPathItem{{path1, raw.WatchID, "CREATE", permWrite, partial1}}
	case hookOpUnlink, hookOpRmdir:
		items = []hookPathItem{{path1, raw.WatchID, "DELETE", permWrite, partial1}}
	case hookOpRename:
		items = []hookPathItem{{path1, raw.WatchID, "DELETE", permWrite, partial1}, {path2, raw.WatchID2, "CREATE", permWrite, partial2}}
	case hookOpLink:
		items = []hookPathItem{{path1, raw.WatchID, "NORMAL", permWrite, partial1}, {path2, raw.WatchID2, "CREATE", permWrite, partial2}}
	case hookOpSetattr:
		items = []hookPathItem{{path1, raw.WatchID, "NORMAL", permAttr, false}}
	case hookOpTruncate:
		items = []hookPathItem{{path1, raw.WatchID, "NORMAL", permWrite, partial1}}
	}

	var events []provider.Event
	if raw.Op == hookOpMknodSpecial {
		// lnx_auditd_susp_special_file_creation_via_mknod_syscall
		rec := p.syscallRecord()
		rec.newNode = newNodeFromHook(raw)
		events = append(events, rec)
	}
	for i, it := range items {
		recName, rule, ok := resolveHookName(it, watches, reg)
		if !ok {
			continue
		}
		if it.nameType == "CREATE" && created != nil {
			created(recName)
		}
		pp := *p
		pp.key, pp.rule = rule.key, rule.String()
		pp.a = nil
		rec := pp.baseFields("PATH")
		rec.AddField("item", strconv.Itoa(i))
		rec.AddField("name", recName)
		rec.AddField("nametype", it.nameType)
		if it.kernelPath != "" && it.kernelPath != recName {
			// The path the process actually used (hard link, symlink, other
			// spelling); the watch matched by inode.
			rec.AddField("resolved_name", it.kernelPath)
		}
		events = append(events, pp.event(rec))
	}
	return events
}

// resolveHookName decides the PATH name of an item and whether a watch rule
// covers it. Inode hits use the watched file's own name (any alias of the
// inode is the same object), as long as that name still belongs to the inode;
// directory/name hits, and inode hits on a name that was deleted or renamed
// away, use the canonical kernel path, translated back to the spelling the
// rules use.
func resolveHookName(it hookPathItem, watches *watchSet, reg *watchRegistry) (name string, rule *watchRule, ok bool) {
	if e, found := reg.entry(it.watchID); found && e.flags&wFile != 0 && it.nameType != "CREATE" {
		if it.kernelPath == e.path || reg.currentName(e) {
			if rule, ok := watches.match(e.path, it.access); ok {
				return e.path, rule, true
			}
		} else {
			// The watched name is gone: the inode number may already be
			// another file's. Name the record by the kernel path below.
			reg.requestRefresh()
		}
	}
	if it.kernelPath == "" {
		return "", nil, false
	}
	if it.partial {
		// Legacy kernels: the walk stopped before the root, so only the leaf
		// is reliable. A direct hit on a watched directory still yields the
		// full name; anything else cannot be attributed safely.
		e, found := reg.entry(it.watchID)
		if !found || e.flags&wDir == 0 {
			return "", nil, false
		}
		full := path.Join(e.path, path.Base(it.kernelPath))
		if rule, ok := watches.match(full, it.access); ok {
			return full, rule, true
		}
		return "", nil, false
	}
	translated := reg.translate(it.kernelPath)
	if rule, ok := watches.match(translated, it.access); ok {
		return translated, rule, true
	}
	if translated != it.kernelPath {
		if rule, ok := watches.match(it.kernelPath, it.access); ok {
			return it.kernelPath, rule, true
		}
	}
	return "", nil, false
}

// setuidSyscallName names the syscall behind an LSM_SETID_* flag.
func setuidSyscallName(flags uint32) string {
	switch flags {
	case 1:
		return "setuid"
	case 2:
		return "setreuid"
	case 4:
		return "setresuid"
	case 8:
		return "setfsuid"
	}
	return "setuid"
}

// Mount flags (linux/mount.h) that decide whether a mount puts anything new
// on the target.
const (
	msRemount = 0x20
	msBind    = 0x1000
)

// mountOnlyChangesFlags reports whether a mount call changes the flags of
// something already mounted: a remount, or a bind mount of a path onto itself
// (what runc does to /proc/sysrq-trigger before it remounts it read-only, and
// systemd for ProtectKernelTunables=yes). It gets no PATH records, so the
// file-watch rules, which match on PATH names, don't fire on it.
func mountOnlyChangesFlags(flags uint32, target, source string) bool {
	if flags&msRemount != 0 {
		return true
	}
	return flags&msBind != 0 && source != "" && path.Clean(source) == target
}

// mountRecords builds SYSCALL (a3 = mount flags, fstype) and PATH records
// (target, then device or bind source) for a mount. raw.Path2 holds
// "<fstype>\x00<device>". A mount that only changes flags (see
// mountOnlyChangesFlags) gets the SYSCALL record alone.
func mountRecords(raw *bpfHookEvent, p *auditProc) []provider.Event {
	p.key = "mount"
	a := [4]uint64{0, 0, 0, uint64(raw.Mode)}
	p.a = &a
	var fstype, dev string
	if b := raw.Path2[:min(int(raw.Path2Len), len(raw.Path2))]; len(b) > 0 {
		parts := strings.SplitN(string(b), "\x00", 3)
		fstype = parts[0]
		if len(parts) > 1 {
			dev = parts[1]
		}
	}
	sc := p.syscallRecord()
	if fstype != "" {
		sc.fields.AddField("fstype", fstype)
	}
	events := []provider.Event{sc}
	target := boundedStr(raw.Path[:], raw.PathLen)
	if mountOnlyChangesFlags(raw.Mode, target, dev) {
		return events
	}
	for i, name := range []string{target, dev} {
		if name == "" {
			continue
		}
		pp := *p
		pp.a = nil
		rec := pp.baseFields("PATH")
		rec.AddField("item", strconv.Itoa(i))
		rec.AddField("name", name)
		rec.AddField("nametype", "NORMAL")
		events = append(events, pp.event(rec))
	}
	return events
}
