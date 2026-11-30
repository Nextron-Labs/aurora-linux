//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// tracefsMountPoint is the directory the kernel provides for tracefs.
const tracefsMountPoint = "/sys/kernel/tracing"

// EnsureTracefs mounts tracefs if it is not mounted yet. Attaching a
// tracepoint reads the event's ID from tracefs, so without it every monitor
// that uses tracepoints fails with "neither debugfs nor tracefs are mounted".
// systemd mounts tracefs at boot, but containers and minimal init systems
// often don't.
//
// Call it before the first tracepoint is attached: cilium/ebpf looks up the
// tracefs path once per process and keeps the result.
func EnsureTracefs() error {
	if tracefsMounted() {
		return nil
	}
	if err := unix.Mount("nodev", tracefsMountPoint, "tracefs", 0, ""); err != nil {
		return fmt.Errorf("tracefs is not mounted, and mounting it at %s failed: %w", tracefsMountPoint, err)
	}
	log.WithField("path", tracefsMountPoint).Info("Mounted tracefs, which tracepoints need")
	return nil
}

// tracefsMounted reports whether tracefs is reachable: mounted anywhere, or
// at /sys/kernel/debug/tracing, where a mounted debugfs provides it.
func tracefsMounted() bool {
	if data, err := os.ReadFile("/proc/self/mounts"); err == nil && mountsHaveTracefs(data) {
		return true
	}
	var st unix.Statfs_t
	for _, dir := range []string{tracefsMountPoint, "/sys/kernel/debug/tracing"} {
		if unix.Statfs(dir, &st) == nil && uint32(st.Type) == unix.TRACEFS_MAGIC {
			return true
		}
	}
	return false
}

// mountsHaveTracefs reports whether a /proc/mounts listing has a tracefs
// mount.
func mountsHaveTracefs(mounts []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(mounts))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[2] == "tracefs" {
			return true
		}
	}
	return false
}
