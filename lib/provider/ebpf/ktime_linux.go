//go:build linux

package ebpf

import "golang.org/x/sys/unix"

// monotonicNanos returns CLOCK_MONOTONIC in nanoseconds, the clock behind
// bpf_ktime_get_ns(). Unlike CLOCK_BOOTTIME it does not advance while the
// host is suspended.
func monotonicNanos() (int64, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, false
	}
	return ts.Nano(), true
}
