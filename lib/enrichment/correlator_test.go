package enrichment

import (
	"runtime"
	"strings"
	"testing"
)

func TestCorrelatorStoreAndLookup(t *testing.T) {
	c, err := NewCorrelator(100)
	if err != nil {
		t.Fatal(err)
	}

	info := &ProcessInfo{
		PID:         1234,
		Image:       "/usr/bin/bash",
		CommandLine: "bash -c echo test",
		User:        "root",
	}

	c.Store(1234, info)

	got := c.Lookup(1234)
	if got == nil {
		t.Fatal("Lookup returned nil")
	}
	if got.Image != "/usr/bin/bash" {
		t.Errorf("Image = %q, want /usr/bin/bash", got.Image)
	}
	if got.CommandLine != "bash -c echo test" {
		t.Errorf("CommandLine = %q, want 'bash -c echo test'", got.CommandLine)
	}
}

func TestCorrelatorLookupMiss(t *testing.T) {
	c, err := NewCorrelator(100)
	if err != nil {
		t.Fatal(err)
	}

	got := c.Lookup(9999)
	if got != nil {
		t.Errorf("expected nil for missing PID, got %v", got)
	}
}

func TestCorrelatorEviction(t *testing.T) {
	c, err := NewCorrelator(2) // tiny cache
	if err != nil {
		t.Fatal(err)
	}

	c.Store(1, &ProcessInfo{PID: 1, Image: "a"})
	c.Store(2, &ProcessInfo{PID: 2, Image: "b"})
	c.Store(3, &ProcessInfo{PID: 3, Image: "c"})

	// PID 1 should have been evicted
	if c.Lookup(1) != nil {
		t.Error("PID 1 should have been evicted")
	}

	// PID 3 should be present
	if c.Lookup(3) == nil {
		t.Error("PID 3 should be present")
	}
}

func TestCorrelatorWithZeroSize(t *testing.T) {
	_, err := NewCorrelator(0)
	if err == nil {
		t.Fatal("NewCorrelator(0) expected error")
	}
}

func TestCorrelatorWithNegativeSize(t *testing.T) {
	_, err := NewCorrelator(-1)
	if err == nil {
		t.Fatal("NewCorrelator(-1) expected error")
	}
}

func TestCorrelatorLen(t *testing.T) {
	c, err := NewCorrelator(100)
	if err != nil {
		t.Fatal(err)
	}

	if c.Len() != 0 {
		t.Errorf("Len() = %d, want 0 for empty cache", c.Len())
	}

	c.Store(1, &ProcessInfo{PID: 1, Image: "a"})
	c.Store(2, &ProcessInfo{PID: 2, Image: "b"})

	if c.Len() != 2 {
		t.Errorf("Len() = %d, want 2", c.Len())
	}
}

func TestCorrelatorUpdate(t *testing.T) {
	c, err := NewCorrelator(100)
	if err != nil {
		t.Fatal(err)
	}

	// Store initial value
	c.Store(1234, &ProcessInfo{PID: 1234, Image: "/usr/bin/bash"})

	// Update with new value
	c.Store(1234, &ProcessInfo{PID: 1234, Image: "/usr/bin/zsh"})

	got := c.Lookup(1234)
	if got == nil {
		t.Fatal("Lookup returned nil")
	}
	if got.Image != "/usr/bin/zsh" {
		t.Errorf("Image = %q, want /usr/bin/zsh (updated)", got.Image)
	}
}

// maxSizeProcessInfo returns an entry as large as the eBPF listener can
// produce: a /proc command line cut at 32 KiB plus the truncation marker, and
// image and working directory paths near PATH_MAX. Every string is a fresh
// allocation, as it is for real events.
func maxSizeProcessInfo(pid uint32) *ProcessInfo {
	return &ProcessInfo{
		PID:              pid,
		Image:            "/" + strings.Repeat("i", 4094),
		CommandLine:      strings.Repeat("A", 32768) + " ...(truncated)",
		User:             "attacker",
		CurrentDirectory: "/" + strings.Repeat("d", 4094),
	}
}

// TestCorrelatorMemoryBoundWithMaxSizeCommandLines is the regression test for
// an unprivileged user starting thousands of processes with 32 KiB arguments:
// with an entry limit only, 16384 of them held about 640 MiB of heap and got
// the daemon OOM-killed under MemoryMax=512M.
func TestCorrelatorMemoryBoundWithMaxSizeCommandLines(t *testing.T) {
	const entries = 16384
	budget := DefaultCorrelationCacheBytes

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	c, err := NewCorrelatorWithBudget(entries, budget)
	if err != nil {
		t.Fatal(err)
	}
	for pid := uint32(1); pid <= entries; pid++ {
		c.Store(pid, maxSizeProcessInfo(pid))
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	live := int64(after.HeapAlloc) - int64(before.HeapAlloc)

	if c.Bytes() > budget {
		t.Fatalf("Bytes() = %d, over the %d budget", c.Bytes(), budget)
	}
	if c.Len() >= entries {
		t.Fatalf("Len() = %d: the byte budget evicted nothing", c.Len())
	}
	// The estimate must track the real heap: allow 10% for allocator and map
	// growth slack.
	if live > budget+budget/10 {
		t.Fatalf("live heap grew by %d MiB for a %d MiB budget (estimate %d MiB, %d entries)",
			live>>20, budget>>20, c.Bytes()>>20, c.Len())
	}
	t.Logf("%d entries, estimate %d MiB, live heap %d MiB", c.Len(), c.Bytes()>>20, live>>20)

	// The most recent processes are kept with their full command line.
	got := c.Lookup(entries)
	if got == nil || got.CommandLine != maxSizeProcessInfo(entries).CommandLine {
		t.Fatal("most recent entry missing or its command line was cut")
	}
	if c.Lookup(1) != nil {
		t.Error("oldest entry kept beyond the byte budget")
	}
	runtime.KeepAlive(c)
}

// TestCorrelatorOrdinaryEntriesUseEntryLimit checks that the byte budget does
// not bind on ordinary command lines: all 16384 entries stay cached.
func TestCorrelatorOrdinaryEntriesUseEntryLimit(t *testing.T) {
	const entries = 16384
	c, err := NewCorrelatorWithBudget(entries, DefaultCorrelationCacheBytes)
	if err != nil {
		t.Fatal(err)
	}
	for pid := uint32(1); pid <= entries+100; pid++ {
		c.Store(pid, &ProcessInfo{
			PID:              pid,
			Image:            "/usr/bin/python3",
			CommandLine:      "python3 /opt/app/worker.py --queue default --concurrency 4 " + strings.Repeat("--flag ", 20),
			User:             "app",
			CurrentDirectory: "/opt/app",
		})
	}
	if c.Len() != entries {
		t.Fatalf("Len() = %d, want %d", c.Len(), entries)
	}
	if c.Bytes() > DefaultCorrelationCacheBytes/4 {
		t.Errorf("ordinary entries take %d MiB", c.Bytes()>>20)
	}
}

func TestCorrelatorRejectsZeroBudget(t *testing.T) {
	if _, err := NewCorrelatorWithBudget(100, 0); err == nil {
		t.Fatal("NewCorrelatorWithBudget(100, 0) expected error")
	}
}
