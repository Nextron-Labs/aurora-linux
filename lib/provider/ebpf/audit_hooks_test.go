package ebpf

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

func hookEvent(op uint32, watchID uint32, path string, access accessPerm) *bpfHookEvent {
	e := &bpfHookEvent{Op: op, Pid: 4242, WatchID: watchID, Access: uint32(access)}
	copy(e.Path[:], path)
	e.PathLen = uint32(len(path) + 1)
	return e
}

func testRegistry(entries map[uint32]watchEntry, aliases ...pathAlias) *watchRegistry {
	r := newWatchRegistry(newWatchSet(defaultAuditWatches), nil, nil)
	r.entries = entries
	r.aliases = aliases
	// The entries name files that need not exist here: treat every watched
	// name as still belonging to its inode.
	r.namesInode = func(*watchRegistry, watchEntry) bool { return true }
	return r
}

func names(events []provider.Event) []string {
	var out []string
	for _, e := range events {
		if e.Value("type").String == "PATH" {
			out = append(out, e.Value("name").String+"|"+e.Value("nametype").String)
		}
	}
	return out
}

func TestHookInodeHitUsesWatchedName(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{7: {path: "/etc/ld.so.preload", flags: wFile, perms: permWA}})
	// A hard link elsewhere (or any other spelling) of the watched inode.
	ev := auditRecordsForHook(hookEvent(hookOpOpen, 7, "/tmp/innocent-link", permWrite), execProc("/bin/sh", "sh", 0), ws, reg, nil)
	if got := strings.Join(names(ev), ","); got != "/etc/ld.so.preload|NORMAL" {
		t.Fatalf("records = %s", got)
	}
	if ev[0].Value("resolved_name").String != "/tmp/innocent-link" {
		t.Fatalf("resolved_name missing: %v", ev[0].Value("resolved_name"))
	}
	// Read access does not satisfy a write/attr watch.
	if ev := auditRecordsForHook(hookEvent(hookOpOpen, 7, "/etc/ld.so.preload", permRead), execProc("/bin/sh", "sh", 0), ws, reg, nil); len(ev) != 0 {
		t.Fatalf("read of a wa-watched file produced %v", names(ev))
	}
}

// fileWatchRegistry registers a watch on each path (real files) and returns
// the registry and the watch id per path.
func fileWatchRegistry(t *testing.T, paths ...string) (*watchSet, *watchRegistry, map[string]uint32) {
	t.Helper()
	var rules []watchRule
	for _, p := range paths {
		rules = append(rules, watchRule{pattern: p, perms: permAll, key: "test_watch"})
	}
	ws := newWatchSet(rules)
	reg := newWatchRegistry(ws, nil, nil)
	reg.sync()
	ids := map[string]uint32{}
	for id, e := range reg.entries {
		if e.flags&wFile != 0 {
			ids[e.path] = id
		}
	}
	for _, p := range paths {
		if ids[p] == 0 {
			t.Skipf("no inode watch for %s (mount table unavailable?)", p)
		}
	}
	return ws, reg, ids
}

func refreshRequested(reg *watchRegistry) bool {
	select {
	case <-reg.refresh:
		return true
	default:
		return false
	}
}

// After `userdel -r`, files such as /etc/group+ reused the inode numbers of
// the deleted dotfiles and were reported as /home/<user>/.bashrc: an inode
// hit is only named after the watched file while that name still is the
// inode.
func TestInodeHitOnDeletedNameIsNotNamedAfterIt(t *testing.T) {
	dir := t.TempDir()
	watched := filepath.Join(dir, ".bashrc")
	if err := os.WriteFile(watched, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws, reg, ids := fileWatchRegistry(t, watched)
	id := ids[watched]
	proc := execProc("/usr/sbin/userdel", "userdel", 0)

	// Another name of the watched inode is still the watched file.
	alias := filepath.Join(dir, "alias")
	if err := os.Link(watched, alias); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names(auditRecordsForHook(hookEvent(hookOpOpen, id, alias, permWrite), proc, ws, reg, nil)), ","); got != watched+"|NORMAL" {
		t.Fatalf("alias records = %q", got)
	}
	// setattr events carry no path: the record is named after the watch.
	if got := strings.Join(names(auditRecordsForHook(hookEvent(hookOpSetattr, id, "", permAttr), proc, ws, reg, nil)), ","); got != watched+"|NORMAL" {
		t.Fatalf("setattr records = %q", got)
	}
	if refreshRequested(reg) {
		t.Fatal("a valid watch must not request a re-sync")
	}

	// The watched name is deleted; its inode number reaches another file.
	if err := os.Remove(watched); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "group+")
	if ev := auditRecordsForHook(hookEvent(hookOpOpen, id, other, permWrite), proc, ws, reg, nil); len(ev) != 0 {
		t.Fatalf("stale inode hit named after the deleted file: %v", names(ev))
	}
	if !refreshRequested(reg) {
		t.Fatal("a stale inode hit must request a re-sync")
	}
	if ev := auditRecordsForHook(hookEvent(hookOpSetattr, id, "", permAttr), proc, ws, reg, nil); len(ev) != 0 {
		t.Fatalf("stale setattr hit named after the deleted file: %v", names(ev))
	}
	// An event that used the watched name itself (the file was deleted
	// before userland saw the event) is still reported.
	if got := strings.Join(names(auditRecordsForHook(hookEvent(hookOpOpen, id, watched, permWrite), proc, ws, reg, nil)), ","); got != watched+"|NORMAL" {
		t.Fatalf("write through the watched name = %q", got)
	}
}

func TestInodeHitAfterRenameAwayUsesNewName(t *testing.T) {
	dir := t.TempDir()
	watched := filepath.Join(dir, "sudoers-x")
	if err := os.WriteFile(watched, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws, reg, ids := fileWatchRegistry(t, watched)
	id := ids[watched]
	proc := execProc("/bin/sh", "sh", 0)

	moved := filepath.Join(dir, "moved")
	if err := os.Rename(watched, moved); err != nil {
		t.Fatal(err)
	}
	if ev := auditRecordsForHook(hookEvent(hookOpOpen, id, moved, permWrite), proc, ws, reg, nil); len(ev) != 0 {
		t.Fatalf("write to the renamed file named after its old name: %v", names(ev))
	}
	// A new file under the watched name is another inode.
	if err := os.WriteFile(watched, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ev := auditRecordsForHook(hookEvent(hookOpOpen, id, moved, permWrite), proc, ws, reg, nil); len(ev) != 0 {
		t.Fatalf("old inode named after the recreated file: %v", names(ev))
	}
}

func TestIsRemovalOp(t *testing.T) {
	for _, op := range []uint32{auditOpRmdir, auditOpUnlink, auditOpUnlinkat, auditOpRename, auditOpRenameat, auditOpRenameat2} {
		if !isRemovalOp(op) {
			t.Fatalf("op %d is a removal", op)
		}
	}
	for _, op := range []uint32{auditOpOpenat, auditOpMkdir, auditOpLink, auditOpChmod, auditOpConnect} {
		if isRemovalOp(op) {
			t.Fatalf("op %d is not a removal", op)
		}
	}
}

func TestHookDirHitTranslatesAliasAndCreates(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{3: {path: "/var/run", flags: wDir, perms: permAll}},
		pathAlias{canonical: "/run", literal: "/var/run"})
	var created []string
	ev := auditRecordsForHook(hookEvent(hookOpCreate, 3, "/run/haldrund.pid", permWrite),
		execProc("/tmp/x", "x", 0), ws, reg, func(n string) { created = append(created, n) })
	if got := strings.Join(names(ev), ","); got != "/var/run/haldrund.pid|CREATE" {
		t.Fatalf("records = %s", got)
	}
	if len(created) != 1 {
		t.Fatal("creation of a watched name must trigger a registry refresh")
	}
	// Unwatched creation in a watched directory is dropped.
	if ev := auditRecordsForHook(hookEvent(hookOpCreate, 3, "/run/unrelated.sock", permWrite), execProc("/x", "x", 0), ws, reg, nil); len(ev) != 0 {
		t.Fatalf("unwatched name produced %v", names(ev))
	}
}

func TestHookRenameAndMknod(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{})
	e := hookEvent(hookOpRename, 0, "/tmp/staged", permWrite)
	copy(e.Path2[:], "/etc/systemd/system/evil.service")
	e.Path2Len = uint32(len("/etc/systemd/system/evil.service") + 1)
	ev := auditRecordsForHook(e, execProc("/usr/bin/mv", "mv", 0), ws, reg, nil)
	if got := strings.Join(names(ev), ","); got != "/etc/systemd/system/evil.service|CREATE" {
		t.Fatalf("rename records = %s", got)
	}
	ev = auditRecordsForHook(hookEvent(hookOpMknodSpecial, 0, "/tmp/fifo", permWrite), execProc("/usr/bin/mkfifo", "mkfifo", 0), ws, reg, nil)
	if len(ev) != 1 || ev[0].Value("SYSCALL").String != "mknod" || ev[0].Value("type").String != "SYSCALL" {
		t.Fatalf("mknod records = %v", ev)
	}
	// Zero path length must never yield a stale buffer.
	stale := &bpfHookEvent{Op: hookOpOpen, Pid: 1, Access: uint32(permWrite)}
	copy(stale.Path[:], "/etc/ld.so.preload")
	if ev := auditRecordsForHook(stale, execProc("/x", "x", 0), ws, reg, nil); len(ev) != 0 {
		t.Fatalf("stale path used: %v", names(ev))
	}
}

// PATH rules fire from security-hook events too (real Sigma rules).
func TestHookRecordsTriggerPathRules(t *testing.T) {
	dir := auditRulesDir(t)
	c := sigma.New(sigma.Config{RuleDirs: []string{dir}, MinLevel: "info", NoCollapseWS: true})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{
		1: {path: "/etc/ld.so.preload", flags: wFile, perms: permWA},
		2: {path: "/etc/os-release", flags: wFile, perms: permRead},
	})
	cases := []struct {
		ev    *bpfHookEvent
		title string
	}{
		{hookEvent(hookOpOpen, 1, "//etc/../etc/ld.so.preload", permWrite), "Modification of ld.so.preload"},
		// "System and Hardware Information Discovery" is a known upstream
		// engine gap (see upstreamEngineGaps), so it is not asserted here.
		{hookEvent(hookOpCreate, 0, "/etc/systemd/system/x.service", permWrite), "Systemd Service Creation"},
	}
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
			t.Errorf("%q not triggered by %s", tc.title, boundedStr(tc.ev.Path[:], tc.ev.PathLen))
		}
	}
}

func TestExpandPattern(t *testing.T) {
	root := t.TempDir()
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("etc/os-release")
	mk("etc/lsb-release")
	mk("etc/passwd")
	mk("etc/audit/rules.d/a.rules")
	mk("home/alice/.bashrc")
	mk("home/bob/notes")

	files, dirs, rec := expandPattern(root + "/etc/*release")
	sort.Strings(files)
	if strings.Join(files, ",") != root+"/etc/lsb-release,"+root+"/etc/os-release" || len(dirs) != 1 || len(rec) != 0 {
		t.Fatalf("glob leaf: files=%v dirs=%v rec=%v", files, dirs, rec)
	}
	files, dirs, rec = expandPattern(root + "/etc/audit/*")
	if len(files) != 1 || len(dirs) != 0 || len(rec) != 2 {
		t.Fatalf("recursive: files=%v dirs=%v rec=%v", files, dirs, rec)
	}
	files, dirs, _ = expandPattern(root + "/home/*/.bashrc")
	if len(files) != 1 || len(dirs) != 2 {
		t.Fatalf("wildcard dir: files=%v dirs=%v", files, dirs)
	}
	// Missing directory: watch the nearest existing ancestor recursively.
	files, dirs, rec = expandPattern(root + "/home/alice/.config/systemd/user/*")
	if len(files) != 0 || len(dirs) != 0 || len(rec) != 1 || rec[0] != root+"/home/alice" {
		t.Fatalf("missing dir: files=%v dirs=%v rec=%v", files, dirs, rec)
	}
}

func TestParseMountInfo(t *testing.T) {
	mi := `22 1 0:21 / / rw - btrfs /dev/sda2 rw
23 22 0:5 / /proc rw - proc proc rw
24 22 0:40 / /home rw - btrfs /dev/sda2 rw
25 22 0:41 / /mnt/with\040space rw - tmpfs tmpfs rw
26 22 0:50 / /home rw - tmpfs tmpfs rw
`
	mt := parseMountInfo(bufio.NewScanner(strings.NewReader(mi)))
	cases := map[string]uint32{
		"/etc/passwd":           0<<20 | 21,
		"/proc/version":         5,
		"/home/alice/.bashrc":   50, // stacked mount: the later one wins
		"/mnt/with space/x":     41,
		"/homeless/not-a-mount": 21,
	}
	for p, want := range cases {
		if got, ok := mt.devFor(p); !ok || got != want {
			t.Errorf("devFor(%s) = %d, %v; want %d", p, got, ok, want)
		}
	}
}

func TestSyscallHookRecordsAndCompatArch(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{})
	e := &bpfHookEvent{Op: hookOpPersonality, Pid: 4242, Access: 0x40000, Flags: hookFlagCompat}
	ev := auditRecordsForHook(e, execProc("/tmp/x", "x", 0), ws, reg, nil)
	if len(ev) != 1 || ev[0].Value("SYSCALL").String != "personality" || ev[0].Value("a0").String != "40000" {
		t.Fatalf("personality record = %v", ev)
	}
	if arch := ev[0].Value("arch").String; arch != auditArchFor(true) || arch == auditArchFor(false) {
		t.Fatalf("compat arch = %s", arch)
	}
	for op, name := range map[uint32]string{hookOpSysinfo: "sysinfo", hookOpMemfdCreate: "memfd_create", hookOpDeleteModule: "delete_module"} {
		ev := auditRecordsForHook(&bpfHookEvent{Op: op, Pid: 1}, execProc("/x", "x", 0), ws, reg, nil)
		if len(ev) != 1 || ev[0].Value("SYSCALL").String != name || ev[0].Value("type").String != "SYSCALL" {
			t.Fatalf("%s record = %v", name, ev)
		}
	}
}

func TestPartialPathOnlyTrustedForDirectDirHits(t *testing.T) {
	ws := newWatchSet(defaultAuditWatches)
	reg := testRegistry(map[uint32]watchEntry{5: {path: "/etc/systemd/system", flags: wDir, perms: permWrite}})
	e := hookEvent(hookOpCreate, 5, "/system/evil.service", permWrite) // walk stopped early
	e.Flags = hookFlagPath1Partial
	if got := strings.Join(names(auditRecordsForHook(e, execProc("/x", "x", 0), ws, reg, nil)), ","); got != "/etc/systemd/system/evil.service|CREATE" {
		t.Fatalf("partial dir hit = %s", got)
	}
	// Partial path without a watched directory: never guessed.
	e = hookEvent(hookOpCreate, 0, "/etc/ld.so.preload", permWrite)
	e.Flags = hookFlagPath1Partial
	if ev := auditRecordsForHook(e, execProc("/x", "x", 0), ws, reg, nil); len(ev) != 0 {
		t.Fatalf("partial name hit attributed: %v", names(ev))
	}
}
