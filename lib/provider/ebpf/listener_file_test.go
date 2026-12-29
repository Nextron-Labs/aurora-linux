package ebpf

import (
	"encoding/binary"
	"testing"
)

func fileEventRecord(name string, flags uint32, dfd int32) []byte {
	b := make([]byte, fileEventSize)
	binary.LittleEndian.PutUint64(b[0:], 42)
	setIdentity(b, 1234, 1000, 1233, 777, 5)
	binary.LittleEndian.PutUint32(b[36:], uint32(dfd))
	binary.LittleEndian.PutUint32(b[40:], 0o1101) // O_CREAT|O_TRUNC|O_WRONLY
	binary.LittleEndian.PutUint32(b[44:], flags)
	binary.LittleEndian.PutUint32(b[48:], uint32(len(name)+1))
	copy(b[52:], name)
	return b
}

func TestDecodeFileEvent(t *testing.T) {
	var e bpfFileEvent
	if err := decodeFileEvent(fileEventRecord("/tmp/x", fileFlagKernelPath, -100), &e); err != nil {
		t.Fatal(err)
	}
	if e.TimestampNs != 42 || e.StartNs != 777 || e.ExecID != 5 || e.Pid != 1234 || e.Uid != 1000 || e.Ppid != 1233 || e.Dfd != -100 || e.OpenFlags != 0o1101 ||
		e.Flags != fileFlagKernelPath || e.FilenameLen != 7 || boundedStr(e.Filename[:], e.FilenameLen) != "/tmp/x" {
		t.Fatalf("decoded %+v", e)
	}
	if err := decodeFileEvent(make([]byte, fileEventSize-1), &e); err == nil {
		t.Fatal("short file record accepted")
	}
}

func TestFileTargetName(t *testing.T) {
	type call struct {
		pid  uint32
		name string
		dfd  int32
	}
	var calls []call
	resolve := func(pid uint32, name string, dfd int32) string {
		calls = append(calls, call{pid, name, dfd})
		return "/resolved/" + name
	}
	cases := []struct {
		name, want string
		flags      uint32
		resolved   bool
	}{
		// Security hook: the kernel's canonical path, never re-resolved
		// against this process's view of /proc or the file system.
		{"/var/lib/docker/x", "/var/lib/docker/x", fileFlagKernelPath, false},
		// Legacy walk stopped early: rules anchored at "/etc/cron.d/" must
		// not match the remainder of /home/u/a/b/c/d/etc/cron.d/evil.
		{"/etc/cron.d/evil", ".../etc/cron.d/evil", fileFlagKernelPath | fileFlagPartial, false},
		// A path longer than the record keeps its end, cut inside a
		// component: the fragment is dropped.
		{"ng-directory-name/x/evil.sh", ".../x/evil.sh", fileFlagKernelPath | fileFlagPartial, false},
		// Tracepoint fallback: the name as the process passed it.
		{"rel.txt", "/resolved/rel.txt", 0, true},
	}
	for _, c := range cases {
		calls = nil
		var e bpfFileEvent
		if err := decodeFileEvent(fileEventRecord(c.name, c.flags, 7), &e); err != nil {
			t.Fatal(err)
		}
		if got := fileTargetName(&e, resolve); got != c.want {
			t.Errorf("%q flags=%d: got %q, want %q", c.name, c.flags, got, c.want)
		}
		if c.resolved != (len(calls) == 1) {
			t.Errorf("%q flags=%d: resolver calls %v", c.name, c.flags, calls)
		}
		if c.resolved && len(calls) == 1 && (calls[0] != call{1234, c.name, 7}) {
			t.Errorf("resolver got %+v", calls[0])
		}
	}
}
