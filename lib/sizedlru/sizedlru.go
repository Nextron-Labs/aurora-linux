// Package sizedlru provides an LRU cache bounded by entry count and by the
// approximate heap memory of its entries.
//
// Aurora's per-process caches hold strings that unprivileged users control
// (command lines, paths). A count bound alone lets anyone who can start
// processes with long arguments grow them to hundreds of MiB; the byte bound
// caps them regardless of entry size.
package sizedlru

import (
	"errors"
	"sync"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// EntryOverhead approximates the heap memory a cache entry costs besides its
// value's own allocations: the LRU list element with the inline value, and
// the map slot.
const EntryOverhead = 160

const (
	maxSmallAlloc = 32 << 10 // largest allocation served from a size class
	pageSize      = 8 << 10  // Go allocates larger objects in whole pages
)

// StringBytes approximates the heap memory behind s. Go rounds small
// allocations up to a size class (about an eighth more at most) and larger
// ones up to whole 8 KiB pages: a 32 KiB command line plus a truncation
// marker occupies 40 KiB.
func StringBytes(s string) int64 {
	n := int64(len(s))
	if n > maxSmallAlloc {
		return (n + pageSize - 1) &^ (pageSize - 1)
	}
	return n + n/8
}

type item[V any] struct {
	val  V
	cost int64
}

// Cache is an LRU cache holding at most maxEntries entries whose estimated
// memory (EntryOverhead plus the cost function's value) stays within
// maxBytes. It is safe for concurrent use.
type Cache[K comparable, V any] struct {
	mu       sync.Mutex
	lru      *simplelru.LRU[K, item[V]]
	cost     func(V) int64
	bytes    int64
	maxBytes int64
}

// New creates a cache. cost returns the heap memory of a value's own
// allocations (pointed-to structs, strings); it is called once per Add.
func New[K comparable, V any](maxEntries int, maxBytes int64, cost func(V) int64) (*Cache[K, V], error) {
	if maxBytes <= 0 {
		return nil, errors.New("sizedlru: byte budget must be positive")
	}
	if cost == nil {
		return nil, errors.New("sizedlru: nil cost function")
	}
	c := &Cache[K, V]{cost: cost, maxBytes: maxBytes}
	// The callback runs inside Add/Remove/RemoveOldest, under c.mu.
	l, err := simplelru.NewLRU[K, item[V]](maxEntries, func(_ K, it item[V]) {
		c.bytes -= it.cost
	})
	if err != nil {
		return nil, err
	}
	c.lru = l
	return c, nil
}

// Add stores v under k as the most recently used entry, then evicts the least
// recently used entries until both bounds hold. A value that alone exceeds the
// byte budget is not stored; an older value under k is dropped then, so Get
// never returns another process's data for k. Add reports whether v was
// stored.
func (c *Cache[K, V]) Add(k K, v V) bool {
	cost := EntryOverhead + c.cost(v)
	c.mu.Lock()
	defer c.mu.Unlock()
	if cost > c.maxBytes {
		c.lru.Remove(k)
		return false
	}
	if old, ok := c.lru.Peek(k); ok {
		// Replacing a value does not run the eviction callback.
		c.bytes -= old.cost
	}
	c.lru.Add(k, item[V]{val: v, cost: cost})
	c.bytes += cost
	// The new entry is the most recent one and fits the budget on its own,
	// so this stops before reaching it.
	for c.bytes > c.maxBytes {
		if _, _, ok := c.lru.RemoveOldest(); !ok {
			break
		}
	}
	return true
}

// Get returns the value stored under k and marks it most recently used.
func (c *Cache[K, V]) Get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.lru.Get(k)
	return it.val, ok
}

// Len returns the number of entries.
func (c *Cache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// Bytes returns the estimated memory of all entries.
func (c *Cache[K, V]) Bytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// MaxBytes returns the byte budget.
func (c *Cache[K, V]) MaxBytes() int64 { return c.maxBytes }
