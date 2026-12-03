package ebpf

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	log "github.com/sirupsen/logrus"
)

// File creation (Event ID 11): like Sysmon's FileCreate, an open that
// created a file (FMODE_CREATED) or overwrote an existing regular file
// (O_TRUNC, opened for writing). Appends, other write opens and
// truncate(2)/ftruncate(2) are not events. Preferred: file_hooks.c, fentry
// on security_file_open, which sees every open whatever the syscall (open,
// openat, openat2, creat, 32-bit callers, io_uring) and resolves the path in
// the kernel. Fallback: file_monitor.c on the open syscall tracepoints.

// file_event.flags (FILE_F_* in bpf/file_event.h).
const (
	fileFlagKernelPath = 1 // Filename is the absolute path resolved in-kernel
	fileFlagPartial    = 2 // ... but only its end (walk stopped early, or path too long)
)

const (
	fileHookProgram = "file_create_hook"
	// partialPathPrefix marks a TargetFilename whose leading directories
	// are missing (legacy kernels, very deep paths, paths longer than the
	// record), so that rules anchored at the start of the path cannot
	// match the remainder.
	partialPathPrefix = "..."
)

// fileSyscalls are the syscalls file_monitor.c traces, in attach order.
// open and creat do not exist on arm64, openat2 not before 5.6.
var fileSyscalls = []string{"openat", "open", "creat", "openat2"}

// initFile loads the file-creation monitor: the security hook where the
// kernel supports it, else the syscall tracepoints.
func (l *Listener) initFile() error {
	herr := l.initFileHook()
	if herr == nil {
		return nil
	}
	log.WithError(herr).Warn("File-creation hook unavailable; using the open syscall tracepoints (32-bit and io_uring callers are missed)")
	if err := l.initFileTracepoints(); err != nil {
		return errors.Join(herr, err)
	}
	return nil
}

// initFileHook loads file_hooks.c and attaches it to security_file_open.
func (l *Listener) initFileHook() error {
	_, coll, legacy, err := loadHookCollection("file_hooks", loadFileHooks, loadFileHooksLegacy, ebpf.CollectionOptions{})
	if err != nil {
		return err
	}
	prog := coll.Programs[fileHookProgram]
	if prog == nil {
		// Pruned: the kernel has no security_file_open (CONFIG_SECURITY off).
		coll.Close()
		return errors.New("security_file_open not in this kernel")
	}
	if err := l.registerSelfPID(coll.Maps["self_pids"], "file"); err != nil {
		coll.Close()
		return err
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: prog, AttachType: ebpf.AttachTraceFEntry})
	if err != nil {
		coll.Close()
		return fmt.Errorf("attaching fentry/security_file_open: %w", err)
	}
	rd, err := ringbuf.NewReader(coll.Maps["file_events"])
	if err != nil {
		lnk.Close()
		coll.Close()
		return fmt.Errorf("creating file ring buffer reader: %w", err)
	}
	l.fileColl, l.fileLinks, l.fileReader = coll, []link.Link{lnk}, rd
	log.WithField("legacy", legacy).Info("File-creation monitor attached (security_file_open)")
	return nil
}

// initFileTracepoints loads file_monitor.c and attaches the enter/exit
// tracepoints of every open syscall this kernel has.
func (l *Listener) initFileTracepoints() error {
	spec, err := loadFileMonitor()
	if err != nil {
		return classifyBPFError(err, "file_monitor")
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return classifyBPFError(err, "file_monitor")
	}
	var links []link.Link
	fail := func(err error) error {
		for _, lnk := range links {
			lnk.Close()
		}
		coll.Close()
		return err
	}
	if err := l.registerSelfPID(coll.Maps["self_pids"], "file"); err != nil {
		return fail(err)
	}

	var attached []string
	for _, sc := range fileSyscalls {
		// Exit first: an enter without its exit would leave entries behind
		// in the in-flight table.
		exit, err := link.Tracepoint("syscalls", "sys_exit_"+sc, coll.Programs["trace_exit_"+sc], nil)
		if err != nil {
			log.WithError(err).WithField("syscall", sc).Debug("File-creation tracepoint unavailable; skipping")
			continue
		}
		enter, err := link.Tracepoint("syscalls", "sys_enter_"+sc, coll.Programs["trace_enter_"+sc], nil)
		if err != nil {
			exit.Close()
			log.WithError(err).WithField("syscall", sc).Debug("File-creation tracepoint unavailable; skipping")
			continue
		}
		links = append(links, exit, enter)
		attached = append(attached, sc)
	}
	if len(attached) == 0 {
		return fail(errors.New("no open syscall tracepoint could be attached"))
	}

	rd, err := ringbuf.NewReader(coll.Maps["file_events"])
	if err != nil {
		return fail(fmt.Errorf("creating file ring buffer reader: %w", err))
	}
	l.fileColl, l.fileLinks, l.fileReader = coll, links, rd
	log.WithField("syscalls", attached).Info("File-creation monitor attached (syscall tracepoints)")
	return nil
}

// fileTargetName returns the TargetFilename of a file event. Paths from the
// security hook are final; names from the tracepoints are resolved against
// the process's cwd or directory fd.
func fileTargetName(raw *bpfFileEvent, resolve func(pid uint32, name string, dfd int32) string) string {
	name := boundedStr(raw.Filename[:], raw.FilenameLen)
	switch {
	case raw.Flags&fileFlagKernelPath == 0:
		return resolve(raw.Pid, name, raw.Dfd)
	case raw.Flags&fileFlagPartial != 0:
		// A path longer than the record was cut at a byte, not at a
		// component: drop the fragment, so that it is not mistaken for a
		// whole directory name.
		if i := strings.IndexByte(name, '/'); i > 0 {
			name = name[i:]
		}
		return partialPathPrefix + name
	default:
		return name
	}
}
