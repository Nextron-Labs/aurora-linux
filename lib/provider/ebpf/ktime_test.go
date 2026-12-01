package ebpf

import (
	"testing"
	"time"
)

func TestKtimeToWallAtSurvivesSuspend(t *testing.T) {
	// Boot at wall 1_000s. Event at monotonic 100s -> wall 1_100s.
	const s = int64(time.Second)
	ev := uint64(100 * s)

	// Before suspend: wall = boot + mono.
	if got := ktimeToWallAt(ev, 1_150*s, 150*s).UnixNano(); got != 1_100*s {
		t.Fatalf("before suspend: got %d want %d", got, 1_100*s)
	}
	// After a 1233 s suspend wall time ran 1233 s ahead of monotonic.
	// Event that happens after resume (mono 200s, wall = 1_200s+1233s).
	if got := ktimeToWallAt(200*uint64(s), 1_250*s+1233*s, 250*s).UnixNano(); got != 1_200*s+1233*s {
		t.Fatalf("after suspend: got %d want %d", got, 1_200*s+1233*s)
	}
}

func TestKtimeWallTracksRealClock(t *testing.T) {
	mono, ok := monotonicNanos()
	if !ok {
		t.Skip("no CLOCK_MONOTONIC")
	}
	// An event "just now" must map to approximately time.Now(), regardless of bootNanos.
	got := ktimeWall(uint64(mono), 12345) // bogus boot time must be ignored
	if d := time.Since(got); d < -time.Second || d > time.Second {
		t.Fatalf("ktimeWall off by %v", d)
	}
}
