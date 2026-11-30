//go:build !linux

package ebpf

// EnsureTracefs is a no-op outside Linux.
func EnsureTracefs() error { return nil }
