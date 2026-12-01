package ebpf

import "time"

// ktimeToWallAt converts a bpf_ktime_get_ns() value (CLOCK_MONOTONIC) to wall
// clock time, given the current wall clock and monotonic readings taken
// together. Computing the offset at conversion time keeps it correct across
// suspend/resume, which moves wall time forward without advancing
// CLOCK_MONOTONIC. (A boot time derived once at startup from /proc/uptime,
// which is CLOCK_BOOTTIME, drifts by the total suspended time.)
func ktimeToWallAt(ktimeNs uint64, wallNowNs, monoNowNs int64) time.Time {
	return time.Unix(0, wallNowNs-monoNowNs+int64(ktimeNs))
}

// ktimeWall converts a BPF ktime to wall clock time using the clocks now.
// If CLOCK_MONOTONIC is unavailable it falls back to bootNanos, a boot time
// computed at startup.
func ktimeWall(ktimeNs uint64, bootNanos int64) time.Time {
	if mono, ok := monotonicNanos(); ok {
		return ktimeToWallAt(ktimeNs, time.Now().UnixNano(), mono)
	}
	return time.Unix(0, bootNanos+int64(ktimeNs))
}
