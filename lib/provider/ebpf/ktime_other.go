//go:build !linux

package ebpf

func monotonicNanos() (int64, bool) { return 0, false }
