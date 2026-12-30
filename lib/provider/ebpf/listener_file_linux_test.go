//go:build linux

package ebpf

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

var fileObjects = map[string]func() (*ciliumebpf.CollectionSpec, error){
	"file_monitor":      loadFileMonitor,
	"file_hooks":        loadFileHooks,
	"file_hooks_legacy": loadFileHooksLegacy,
}

// TestFileEventLayoutMatchesBTF checks decodeFileEvent against struct
// file_event as clang laid it out in each compiled object: every C member
// must land in the Go field of the same meaning.
func TestFileEventLayoutMatchesBTF(t *testing.T) {
	fields := map[string]func(e *bpfFileEvent) uint64{
		"timestamp_ns": func(e *bpfFileEvent) uint64 { return e.TimestampNs },
		"start_ns":     func(e *bpfFileEvent) uint64 { return e.StartNs },
		"exec_id":      func(e *bpfFileEvent) uint64 { return e.ExecID },
		"ppid":         func(e *bpfFileEvent) uint64 { return uint64(e.Ppid) },
		"pid":          func(e *bpfFileEvent) uint64 { return uint64(e.Pid) },
		"uid":          func(e *bpfFileEvent) uint64 { return uint64(e.Uid) },
		"dfd":          func(e *bpfFileEvent) uint64 { return uint64(uint32(e.Dfd)) },
		"open_flags":   func(e *bpfFileEvent) uint64 { return uint64(e.OpenFlags) },
		"flags":        func(e *bpfFileEvent) uint64 { return uint64(e.Flags) },
		"filename_len": func(e *bpfFileEvent) uint64 { return uint64(e.FilenameLen) },
		"filename":     func(e *bpfFileEvent) uint64 { return uint64(e.Filename[0]) },
	}
	for name, load := range fileObjects {
		spec, err := load()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var st *btf.Struct
		if err := spec.Types.TypeByName("file_event", &st); err != nil {
			t.Fatalf("%s: struct file_event not in BTF: %v", name, err)
		}
		if st.Size != fileEventSize {
			t.Errorf("%s: sizeof(struct file_event) = %d, decoder expects %d", name, st.Size, fileEventSize)
		}
		if len(st.Members) != len(fields) {
			t.Errorf("%s: struct file_event has %d members, decoder knows %d", name, len(st.Members), len(fields))
		}
		if n, err := btf.Sizeof(st.Members[len(st.Members)-1].Type); err != nil || n != filePathBytes {
			t.Errorf("%s: filename is %d bytes, decoder expects %d", name, n, filePathBytes)
		}
		for i, m := range st.Members {
			get, ok := fields[m.Name]
			if !ok {
				t.Errorf("%s: member %s unknown to the decoder", name, m.Name)
				continue
			}
			buf := make([]byte, st.Size)
			marker := byte(i + 1)
			buf[m.Offset.Bytes()] = marker // little endian: low byte
			var e bpfFileEvent
			if err := decodeFileEvent(buf, &e); err != nil {
				t.Fatal(err)
			}
			if got := get(&e); got != uint64(marker) {
				t.Errorf("%s: member %s at offset %d decoded as %d, want %d", name, m.Name, m.Offset.Bytes(), got, marker)
			}
		}
	}
}

// TestFileProgramsMatchLoader checks the program and map names
// listener_file.go looks up.
func TestFileProgramsMatchLoader(t *testing.T) {
	for name, load := range fileObjects {
		spec, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{"file_events", "file_lost_events", "self_pids"} {
			if spec.Maps[m] == nil {
				t.Errorf("%s: map %s missing", name, m)
			}
		}
		if name == "file_monitor" {
			for _, sc := range fileSyscalls {
				for _, dir := range []string{"enter", "exit"} {
					p := spec.Programs["trace_"+dir+"_"+sc]
					if p == nil || p.SectionName != "tracepoint/syscalls/sys_"+dir+"_"+sc {
						t.Errorf("file_monitor: no program for sys_%s_%s", dir, sc)
					}
				}
			}
			if len(spec.Programs) != 2*len(fileSyscalls) {
				t.Errorf("file_monitor: %d programs, loader attaches %d", len(spec.Programs), 2*len(fileSyscalls))
			}
			continue
		}
		p := spec.Programs[fileHookProgram]
		if p == nil || p.AttachTo != "security_file_open" || p.AttachType != ciliumebpf.AttachTraceFEntry {
			t.Errorf("%s: %s is not fentry/security_file_open: %+v", name, fileHookProgram, p)
		}
	}
}

// Live test: loads the programs into the running kernel and creates files
// through every entry point. Needs root and kernel BTF; opt in with
//
//	AURORA_LIVE_FILE_TEST=1 go test ./lib/provider/ebpf -run TestLiveFileCreate -v
//
// It runs the security hook (default and legacy build) and the tracepoint
// fallback in turn.
func TestLiveFileCreate(t *testing.T) {
	if os.Getenv("AURORA_LIVE_FILE_TEST") != "1" {
		t.Skip("set AURORA_LIVE_FILE_TEST=1 (root) to run")
	}
	modes := []struct {
		name   string
		legacy bool
		hook   bool
	}{{"hook", false, true}, {"hook-legacy", true, true}, {"tracepoints", false, false}}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			if m.legacy {
				t.Setenv("AURORA_BPF_LEGACY", "1")
			}
			c := startFileCollector(t, m.hook)
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			p := func(n string) string { return filepath.Join(dir, n) }
			sentinel := 0
			// flush waits for the event of a later creation by another
			// process: everything before it has been read.
			flush := func() {
				t.Helper()
				sentinel++
				s := p("sentinel" + strconv.Itoa(sentinel))
				if out, err := exec.Command("sh", "-c", ": > "+s).CombinedOutput(); err != nil {
					t.Fatalf("sh: %v %s", err, out)
				}
				c.wait(t, s)
			}
			noEvent := func(name string) {
				t.Helper()
				flush()
				if c.seen(name) {
					t.Errorf("unexpected event for %s", name)
				}
			}

			created := p("new.txt")
			touch(t, created)
			ev := c.wait(t, created)
			if ev.Value("Image").String == "" || ev.Value("ProcessId").String == "" {
				t.Errorf("event lacks Image/ProcessId: %v", ev)
			}

			// As Sysmon's FileCreate: one event per open that creates a
			// file or truncates an existing regular file opened for
			// writing; none for appends, plain writes, reads, devices and
			// truncate(2).
			sh := func(cmd string) func() {
				return func() {
					if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
						t.Fatalf("sh -c %q: %v %s", cmd, err, out)
					}
				}
			}
			open := func(name string, flags int) func() {
				return func() {
					fd, err := unix.Open(name, flags, 0o600)
					if err != nil {
						t.Fatalf("open %s: %v", name, err)
					}
					unix.Close(fd)
				}
			}
			existing := p("existing.txt")
			touch(t, existing)
			c.wait(t, existing)
			steps := []struct {
				desc   string
				run    func()
				target string
				want   int
			}{
				{"echo x > existing-regular-file", sh("echo x > " + existing), existing, 1},
				{"echo x > new-file", sh("echo x > " + p("new-sh.txt")), p("new-sh.txt"), 1},
				{"echo x > /dev/null", sh("echo x > /dev/null"), "/dev/null", 0},
				{"echo x >> existing-file", sh("echo x >> " + existing), existing, 0},
				{"cat existing-file", sh("cat " + existing), existing, 0},
				{"O_CREAT|O_TRUNC, new file", open(p("new-trunc.txt"), unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC), p("new-trunc.txt"), 1},
				{"O_RDWR|O_TRUNC, existing file", open(existing, unix.O_RDWR|unix.O_TRUNC), existing, 1},
				{"O_WRONLY|O_CREAT|O_APPEND, existing file", open(existing, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND), existing, 0},
				{"O_WRONLY, existing file", open(existing, unix.O_WRONLY), existing, 0},
				{"O_RDONLY|O_TRUNC, existing file", open(existing, unix.O_RDONLY|unix.O_TRUNC), existing, 0},
				{"truncate(2)", func() {
					if err := unix.Truncate(existing, 0); err != nil {
						t.Fatal(err)
					}
				}, existing, 0},
			}
			for _, s := range steps {
				c.forget(s.target)
				s.run()
				flush()
				got := c.count(s.target)
				t.Logf("%-42s %d event(s)", s.desc+":", got)
				if got != s.want {
					t.Errorf("%s: %d events for %s, want %d", s.desc, got, s.target, s.want)
				}
			}

			// Relative to a directory fd.
			dfd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Openat(dfd, "rel.txt", unix.O_CREAT|unix.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			unix.Close(fd)
			c.wait(t, p("rel.txt"))
			unix.Close(dfd)

			// openat2
			fd, err = unix.Openat2(unix.AT_FDCWD, p("openat2.txt"), &unix.OpenHow{Flags: unix.O_CREAT | unix.O_WRONLY, Mode: 0o600})
			if err != nil {
				t.Fatal(err)
			}
			unix.Close(fd)
			c.wait(t, p("openat2.txt"))

			// open(2) and creat(2): x86-64 only (musl's open(), glibc's creat()).
			if runtime.GOARCH == "amd64" {
				const sysOpen, sysCreat = 2, 85
				for nr, n := range map[uintptr]string{sysOpen: "open.txt", sysCreat: "creat.txt"} {
					name := append([]byte(p(n)), 0)
					a2 := uintptr(unix.O_CREAT | unix.O_WRONLY)
					a3 := uintptr(0o600)
					if nr == sysCreat {
						a2, a3 = 0o600, 0
					}
					r, _, errno := unix.Syscall(nr, uintptr(unsafe.Pointer(&name[0])), a2, a3)
					runtime.KeepAlive(name)
					if errno != 0 {
						t.Fatalf("syscall %d: %v", nr, errno)
					}
					unix.Close(int(r))
					c.wait(t, p(n))
				}
			}

			// Deeper than the legacy walk (8 steps): flagged, not mistaken
			// for a shallow path.
			deepDir := filepath.Join(dir, "a/b/c/d/e/f/g/h")
			if err := os.MkdirAll(deepDir, 0o700); err != nil {
				t.Fatal(err)
			}
			deep := filepath.Join(deepDir, "deep.txt")
			touch(t, deep)
			if m.legacy {
				flush()
				got := c.targetLike("deep.txt")
				if got == "" || got == deep || !strings.HasPrefix(got, partialPathPrefix+"/") || !strings.HasSuffix(deep, got[len(partialPathPrefix):]) {
					t.Errorf("legacy deep path reported as %q", got)
				}
			} else {
				c.wait(t, deep)
			}

			// Longer than the record (511 bytes): the hook keeps the end,
			// from the first whole component, flagged partial, so the
			// file name still matches. The tracepoints resolve the
			// relative name through the directory fd in /proc.
			long := dir
			for _, r := range "klm" {
				long = filepath.Join(long, strings.Repeat(string(r), 200))
			}
			if err := os.MkdirAll(long, 0o700); err != nil {
				t.Fatal(err)
			}
			longFile := filepath.Join(long, "long.txt")
			ldfd, err := unix.Open(long, unix.O_DIRECTORY|unix.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if fd, err = unix.Openat(ldfd, "long.txt", unix.O_CREAT|unix.O_WRONLY, 0o600); err != nil {
				t.Fatal(err)
			}
			unix.Close(fd)
			if m.hook {
				flush()
				got := c.targetLike("long.txt")
				rest := strings.TrimPrefix(got, partialPathPrefix)
				if rest == got || !strings.HasPrefix(rest, "/") || !strings.HasSuffix(longFile, rest) || len(rest) > 511 {
					t.Errorf("path of %d bytes reported as %q", len(longFile), got)
				}
			} else {
				c.wait(t, longFile)
			}
			unix.Close(ldfd)

			// A short-lived process with a relative name: gone before
			// userland could read its cwd.
			if out, err := exec.Command("sh", "-c", "cd "+dir+" && : > child.txt").CombinedOutput(); err != nil {
				t.Fatalf("sh: %v %s", err, out)
			}
			// io_uring opens never pass the syscall tracepoints.
			if fd, err := ioUringOpenat(p("uring.txt"), unix.O_CREAT|unix.O_WRONLY, 0o600); err != nil {
				t.Logf("io_uring unavailable: %v", err)
			} else {
				unix.Close(fd)
				if m.hook {
					c.wait(t, p("uring.txt"))
				}
			}
			if m.hook {
				c.wait(t, p("child.txt"))
			} else {
				flush()
				t.Logf("tracepoints: child.txt reported as %q, io_uring create seen: %v",
					c.targetLike("child.txt"), c.seen(p("uring.txt")))
			}

			// Aurora's own creations are not reported.
			if err := c.l.fileColl.Maps["self_pids"].Put(uint32(os.Getpid()), uint8(1)); err != nil {
				t.Fatal(err)
			}
			touch(t, p("self.txt"))
			noEvent(p("self.txt"))

			if lost := c.l.LostEvents(); lost != 0 {
				t.Errorf("lost events: %d", lost)
			}
		})
	}
}

// TestLiveFileCreateNamesTheProcess lets hundreds of processes create a file
// and exit at once. Every event must name its program, and every alert would
// name its command line and parent.
func TestLiveFileCreateNamesTheProcess(t *testing.T) {
	if os.Getenv("AURORA_LIVE_FILE_TEST") != "1" {
		t.Skip("set AURORA_LIVE_FILE_TEST=1 (root) to run")
	}
	t.Run("hook", func(t *testing.T) { testNamesTheProcess(t, true) })
	t.Run("tracepoints", func(t *testing.T) { testNamesTheProcess(t, false) })
}

func testNamesTheProcess(t *testing.T, hook bool) {
	const each = 250
	l := newFileTestListener(t, hook)
	corr, err := enrichment.NewCorrelator(4096)
	if err != nil {
		t.Fatal(err)
	}
	l.correlator = corr
	l.enableExec = true
	if err := l.initExec(); err != nil {
		t.Fatal(err)
	}
	l.initExecExe()
	if l.exeColl == nil {
		t.Skip("needs the in-kernel exe path resolver (kernel 5.17+)")
	}
	type seen struct{ image, cmdline, parent string }
	var mu sync.Mutex
	events := map[string]seen{}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	go l.SendEvents(func(e provider.Event) {
		name := e.Value("TargetFilename").String
		if filepath.Dir(name) != dir {
			return
		}
		f := e.(provider.AlertFielder).AlertFields()
		mu.Lock()
		defer mu.Unlock()
		events[filepath.Base(name)] = seen{e.Value("Image").String, f["CommandLine"], f["ParentImage"]}
	})
	defer l.Close()
	time.Sleep(200 * time.Millisecond)

	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	script := `i=0; while [ $i -lt ` + strconv.Itoa(each) + ` ]; do touch ` +
		dir + `/exec$i; (echo x > ` + dir + `/fork$i); true x$i | cat > ` + dir + `/redirect$i; i=$((i+1)); done`
	cmd := exec.Command(sh, "-c", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	time.Sleep(time.Second)

	mu.Lock()
	defer mu.Unlock()
	bad := 0
	for i := 0; i < each; i++ {
		n := strconv.Itoa(i)
		e, f, r := events["exec"+n], events["fork"+n], events["redirect"+n]
		// The shell's child opens the file of a redirection before it execs.
		okRedirect := r.image == sh && r.cmdline == sh+" -c "+script || filepath.Base(r.image) != filepath.Base(sh) && r.cmdline == "cat"
		if filepath.Base(e.image) == filepath.Base(sh) || e.image == "" || e.cmdline != "touch "+dir+"/exec"+n || e.parent != sh ||
			f.image != sh || f.cmdline != sh+" -c "+script || f.parent != sh || !okRedirect || r.parent != sh {
			if bad++; bad <= 5 {
				t.Errorf("%d:\n exec     %.200q\n fork     %.200q\n redirect %.200q", i, e, f, r)
			}
		}
	}
	t.Logf("%d of %d rounds incomplete", bad, each)
}

// TestLiveFileCreateOverhead reports the cost the monitor adds to opens of
// an existing file that are not reported (the hot path): reads, and the
// O_WRONLY|O_CREAT|O_APPEND opens of loggers. Same opt-in as above.
func TestLiveFileCreateOverhead(t *testing.T) {
	if os.Getenv("AURORA_LIVE_FILE_TEST") != "1" {
		t.Skip("set AURORA_LIVE_FILE_TEST=1 (root) to run")
	}
	f := filepath.Join(t.TempDir(), "existing")
	touch(t, f)
	const n = 200000
	measure := func(flags int) time.Duration {
		start := time.Now()
		for i := 0; i < n; i++ {
			fd, err := unix.Open(f, flags, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			unix.Close(fd)
		}
		return time.Since(start) / n
	}
	kinds := []struct {
		name  string
		flags int
	}{{"O_RDONLY", unix.O_RDONLY}, {"O_WRONLY|O_CREAT|O_APPEND", unix.O_WRONLY | unix.O_CREAT | unix.O_APPEND}}
	base := map[string]time.Duration{}
	for _, k := range kinds {
		measure(k.flags) // warm up
		base[k.name] = measure(k.flags)
	}
	for _, hook := range []bool{false, true} { // tracepoints first: the hook may skip
		l := newFileTestListener(t, hook)
		for _, k := range kinds {
			t.Logf("open+close %s: %v without monitor, %v with %s", k.name, base[k.name], measure(k.flags), l.fileMode())
		}
		l.Close()
	}
}

func (l *Listener) fileMode() string {
	if l.fileColl.Programs[fileHookProgram] != nil {
		return "security_file_open hook"
	}
	return "tracepoints"
}

func touch(t *testing.T, name string) {
	t.Helper()
	fd, err := unix.Open(name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
}

func newFileTestListener(t *testing.T, hook bool) *Listener {
	t.Helper()
	l := NewListener(nil)
	// Not this process: its own creations are what the test observes.
	l.selfPID = 1<<31 - 1
	l.bootNanos = bootTimeNanos()
	uc, err := NewUserCache(16)
	if err != nil {
		t.Fatal(err)
	}
	l.userCache = uc
	l.enableFile = true
	if hook {
		if err := l.initFileHook(); err != nil {
			// e.g. arm64 before 6.0: no BPF trampoline.
			t.Skipf("security_file_open hook unavailable on this kernel: %v", err)
		}
	} else if err := l.initFileTracepoints(); err != nil {
		t.Fatal(err)
	}
	return l
}

type fileCollector struct {
	l      *Listener
	mu     sync.Mutex
	events []provider.Event
}

func startFileCollector(t *testing.T, hook bool) *fileCollector {
	c := &fileCollector{l: newFileTestListener(t, hook)}
	var done atomic.Bool
	go func() {
		c.l.SendEvents(func(e provider.Event) {
			c.mu.Lock()
			c.events = append(c.events, e)
			c.mu.Unlock()
		})
		done.Store(true)
	}()
	t.Cleanup(func() {
		c.l.Close()
		for i := 0; i < 100 && !done.Load(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
	})
	return c
}

func (c *fileCollector) find(target string) provider.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.events {
		if e.Value("TargetFilename").String == target {
			return e
		}
	}
	return nil
}

func (c *fileCollector) seen(target string) bool { return c.find(target) != nil }

func (c *fileCollector) count(target string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.events {
		if e.Value("TargetFilename").String == target {
			n++
		}
	}
	return n
}

// forget drops the events seen so far for target.
func (c *fileCollector) forget(target string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.events[:0]
	for _, e := range c.events {
		if e.Value("TargetFilename").String != target {
			kept = append(kept, e)
		}
	}
	c.events = kept
}

func (c *fileCollector) targetLike(base string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.events {
		if tf := e.Value("TargetFilename").String; filepath.Base(tf) == base {
			return tf
		}
	}
	return ""
}

func (c *fileCollector) wait(t *testing.T, target string) provider.Event {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e := c.find(target); e != nil {
			return e
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.mu.Lock()
	var got []string
	for _, e := range c.events {
		got = append(got, e.Value("TargetFilename").String)
	}
	c.mu.Unlock()
	t.Fatalf("no event for %s; got %q", target, got)
	return nil
}

// ioUringOpenat creates/opens a file through io_uring (IORING_OP_OPENAT),
// without liburing.
func ioUringOpenat(path string, flags, mode uint32) (int, error) {
	type sqOff struct {
		Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
		UserAddr                                                        uint64
	}
	type cqOff struct {
		Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
		UserAddr                                                        uint64
	}
	var p struct {
		SqEntries, CqEntries, Flags, SqThreadCPU, SqThreadIdle, Features, WqFd uint32
		Resv                                                                   [3]uint32
		SqOff                                                                  sqOff
		CqOff                                                                  cqOff
	}
	r, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		return -1, errno
	}
	ring := int(r)
	defer unix.Close(ring)
	const featSingleMmap = 1
	sqSize := int(p.SqOff.Array + p.SqEntries*4)
	cqSize := int(p.CqOff.Cqes + p.CqEntries*16)
	if p.Features&featSingleMmap == 0 {
		return -1, unix.ENOTSUP
	}
	size := max(sqSize, cqSize)
	sq, err := unix.Mmap(ring, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return -1, err
	}
	defer unix.Munmap(sq)
	sqes, err := unix.Mmap(ring, 0x10000000, int(p.SqEntries*64), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return -1, err
	}
	defer unix.Munmap(sqes)

	name := append([]byte(path), 0)
	sqe := sqes[:64]
	clear(sqe)
	sqe[0] = 18 // IORING_OP_OPENAT
	dfd := int32(unix.AT_FDCWD)
	binary.LittleEndian.PutUint32(sqe[4:], uint32(dfd))
	binary.LittleEndian.PutUint64(sqe[16:], uint64(uintptr(unsafe.Pointer(&name[0]))))
	binary.LittleEndian.PutUint32(sqe[24:], mode)
	binary.LittleEndian.PutUint32(sqe[28:], flags)
	u32 := func(off uint32) *uint32 { return (*uint32)(unsafe.Pointer(&sq[off])) }
	tail := atomic.LoadUint32(u32(p.SqOff.Tail))
	*u32(p.SqOff.Array + 4*(tail&*u32(p.SqOff.RingMask))) = 0
	atomic.StoreUint32(u32(p.SqOff.Tail), tail+1)
	const enterGetEvents = 1
	_, _, errno = unix.Syscall6(unix.SYS_IO_URING_ENTER, uintptr(ring), 1, 1, enterGetEvents, 0, 0)
	runtime.KeepAlive(name)
	if errno != 0 {
		return -1, errno
	}
	head := atomic.LoadUint32(u32(p.CqOff.Head))
	cqe := sq[p.CqOff.Cqes+16*(head&*u32(p.CqOff.RingMask)):]
	res := int32(binary.LittleEndian.Uint32(cqe[8:]))
	if res < 0 {
		return -1, unix.Errno(-res)
	}
	return int(res), nil
}
