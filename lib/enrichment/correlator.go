package enrichment

import (
	"github.com/Nextron-Labs/aurora-linux/lib/sizedlru"
)

// ProcessInfo stores cached data about a previously observed process.
type ProcessInfo struct {
	PID uint32
	// StartNs is when the process started, in nanoseconds since boot: the
	// cache is keyed by pid, and pids are reused. ExecID and the time of the
	// exec tell the programs one process ran apart. 0 = unknown.
	StartNs uint64
	ExecID  uint64
	ExecNs  uint64

	Image            string
	CommandLine      string
	User             string
	CurrentDirectory string

	// The parent when the process exec'd, as in its process_creation event.
	ParentImage       string
	ParentCommandLine string
}

// DefaultCorrelationCacheBytes is the default memory budget of the parent
// process cache. Ordinary entries take a few hundred bytes, so 16384 of them
// stay far below it; it only evicts early when the average entry exceeds
// 4 KiB, such as when someone starts thousands of processes with 32 KiB
// command lines.
const DefaultCorrelationCacheBytes int64 = 64 << 20

// processInfoBytes is the heap size of a ProcessInfo struct: 128 bytes on
// 64-bit, allocated in the 128-byte size class.
const processInfoBytes = 128

// Correlator provides an LRU-based cross-event correlation cache for
// parent process lookups, bounded by entry count and by memory.
type Correlator struct {
	cache *sizedlru.Cache[uint32, *ProcessInfo]
}

// NewCorrelator creates a correlator holding at most maxEntries processes
// within DefaultCorrelationCacheBytes.
func NewCorrelator(maxEntries int) (*Correlator, error) {
	return NewCorrelatorWithBudget(maxEntries, DefaultCorrelationCacheBytes)
}

// NewCorrelatorWithBudget creates a correlator holding at most maxEntries
// processes whose cached data takes at most about maxBytes of memory. The
// least recently used processes are evicted first.
func NewCorrelatorWithBudget(maxEntries int, maxBytes int64) (*Correlator, error) {
	cache, err := sizedlru.New[uint32, *ProcessInfo](maxEntries, maxBytes, processInfoCost)
	if err != nil {
		return nil, err
	}
	return &Correlator{cache: cache}, nil
}

func processInfoCost(info *ProcessInfo) int64 {
	if info == nil {
		return 0
	}
	return processInfoBytes +
		sizedlru.StringBytes(info.Image) +
		sizedlru.StringBytes(info.CommandLine) +
		sizedlru.StringBytes(info.User) +
		sizedlru.StringBytes(info.CurrentDirectory) +
		// Usually shared with the parent's own entry, but they outlive it.
		sizedlru.StringBytes(info.ParentImage) +
		sizedlru.StringBytes(info.ParentCommandLine)
}

// Store adds or updates process info in the correlation cache.
func (c *Correlator) Store(pid uint32, info *ProcessInfo) {
	c.cache.Add(pid, info)
}

// Lookup retrieves process info from the cache. Returns nil if not found.
func (c *Correlator) Lookup(pid uint32) *ProcessInfo {
	info, ok := c.cache.Get(pid)
	if !ok {
		return nil
	}
	return info
}

// Len returns the current number of entries in the cache.
func (c *Correlator) Len() int {
	return c.cache.Len()
}

// Bytes returns the estimated memory held by the cached entries.
func (c *Correlator) Bytes() int64 {
	return c.cache.Bytes()
}
