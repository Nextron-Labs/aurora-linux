package sizedlru

import (
	"strings"
	"sync"
	"testing"
)

func strCost(s string) int64 { return int64(len(s)) }

// checkBytes verifies the running byte count against the stored entries.
func checkBytes[K comparable, V any](t *testing.T, c *Cache[K, V]) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var sum int64
	for _, it := range c.lru.Values() {
		sum += it.cost
	}
	if sum != c.bytes {
		t.Fatalf("byte count %d, entries hold %d", c.bytes, sum)
	}
	if c.bytes > c.maxBytes {
		t.Fatalf("byte count %d over budget %d", c.bytes, c.maxBytes)
	}
}

func TestStringBytes(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want int64
	}{
		{0, 0},
		{80, 90},
		{4096, 4608},
		{32 << 10, 36 << 10},
		{32<<10 + len(" ...(truncated)"), 40 << 10}, // a truncated /proc command line
		{40 << 10, 40 << 10},
	} {
		if got := StringBytes(strings.Repeat("a", tc.n)); got != tc.want {
			t.Errorf("StringBytes(%d bytes) = %d, want %d", tc.n, got, tc.want)
		}
	}
}

func TestNewRejectsBadBounds(t *testing.T) {
	if _, err := New[int, string](0, 1024, strCost); err == nil {
		t.Error("zero entries accepted")
	}
	if _, err := New[int, string](8, 0, strCost); err == nil {
		t.Error("zero byte budget accepted")
	}
	if _, err := New[int, string](8, 1024, nil); err == nil {
		t.Error("nil cost function accepted")
	}
}

func TestByteBudgetEvictsLeastRecentlyUsed(t *testing.T) {
	// Room for three 100-byte values, far fewer than the entry limit.
	c, err := New[int, string](100, 3*(EntryOverhead+100), strCost)
	if err != nil {
		t.Fatal(err)
	}
	v := strings.Repeat("x", 100)
	c.Add(1, v)
	c.Add(2, v)
	c.Add(3, v)
	if _, ok := c.Get(1); !ok { // 1 is now the most recently used
		t.Fatal("entry 1 missing before the budget is reached")
	}
	c.Add(4, v)
	if _, ok := c.Get(2); ok {
		t.Error("least recently used entry 2 not evicted")
	}
	for _, k := range []int{1, 3, 4} {
		if _, ok := c.Get(k); !ok {
			t.Errorf("entry %d evicted", k)
		}
	}
	if c.Len() != 3 || c.Bytes() != 3*(EntryOverhead+100) {
		t.Errorf("Len %d Bytes %d", c.Len(), c.Bytes())
	}
	checkBytes(t, c)
}

func TestEntryLimitStillApplies(t *testing.T) {
	c, err := New[int, string](2, 1<<20, strCost)
	if err != nil {
		t.Fatal(err)
	}
	c.Add(1, "a")
	c.Add(2, "b")
	c.Add(3, "c")
	if _, ok := c.Get(1); ok {
		t.Error("entry 1 not evicted by the entry limit")
	}
	if c.Len() != 2 || c.Bytes() != 2*(EntryOverhead+1) {
		t.Errorf("Len %d Bytes %d", c.Len(), c.Bytes())
	}
	checkBytes(t, c)
}

func TestReplaceAccountsNewValueOnly(t *testing.T) {
	c, err := New[int, string](8, 1<<20, strCost)
	if err != nil {
		t.Fatal(err)
	}
	c.Add(1, strings.Repeat("x", 1000))
	c.Add(1, "short")
	if got, _ := c.Get(1); got != "short" {
		t.Fatalf("Get = %q", got)
	}
	if c.Bytes() != EntryOverhead+5 {
		t.Errorf("Bytes = %d, want %d", c.Bytes(), EntryOverhead+5)
	}
	checkBytes(t, c)
}

func TestOversizedValueIsNotStoredAndDropsOld(t *testing.T) {
	c, err := New[int, string](8, 1000, strCost)
	if err != nil {
		t.Fatal(err)
	}
	c.Add(1, "old")
	c.Add(2, "other")
	if c.Add(1, strings.Repeat("x", 1000)) {
		t.Fatal("value larger than the budget stored")
	}
	if _, ok := c.Get(1); ok {
		t.Error("stale value kept for a key whose new value did not fit")
	}
	if _, ok := c.Get(2); !ok {
		t.Error("unrelated entry evicted by an oversized value")
	}
	checkBytes(t, c)
}

func TestConcurrentUseKeepsByteCount(t *testing.T) {
	c, err := New[int, string](64, 20*(EntryOverhead+64), strCost)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				k := (g*7 + i) % 100
				c.Add(k, strings.Repeat("v", k%64+1))
				c.Get((k + 3) % 100)
			}
		}(g)
	}
	wg.Wait()
	checkBytes(t, c)
}
