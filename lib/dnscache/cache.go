package dnscache

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

const (
	// DefaultSize is the number of addresses the cache keeps.
	DefaultSize = 65536
	// minTTL keeps a mapping at least this long, whatever the record's TTL:
	// clients reuse connections and resolver caches well past short TTLs.
	minTTL = 10 * time.Minute
	// maxTTL bounds how long a mapping is kept.
	maxTTL = 24 * time.Hour
)

type entry struct {
	addr    netip.Addr
	name    string
	expires time.Time
}

// Cache maps addresses to the name that last resolved to them. It is safe for
// concurrent use; when full it drops the least recently added address.
type Cache struct {
	mu    sync.Mutex
	size  int
	items map[netip.Addr]*list.Element
	order *list.List // front = oldest
	now   func() time.Time
}

// New returns a cache for up to size addresses (DefaultSize if size <= 0).
func New(size int) *Cache {
	if size <= 0 {
		size = DefaultSize
	}
	return &Cache{size: size, items: make(map[netip.Addr]*list.Element), order: list.New(), now: time.Now}
}

// Add records that name resolved to addr with the given record TTL.
func (c *Cache) Add(addr netip.Addr, name string, ttl uint32) {
	if !addr.IsValid() || name == "" {
		return
	}
	addr = addr.Unmap()
	keep := time.Duration(ttl) * time.Second
	if keep < minTTL {
		keep = minTTL
	}
	if keep > maxTTL {
		keep = maxTTL
	}
	e := entry{addr: addr, name: name, expires: c.now().Add(keep)}

	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[addr]; ok {
		el.Value = e
		c.order.MoveToBack(el)
		return
	}
	for c.order.Len() >= c.size {
		oldest := c.order.Front()
		delete(c.items, oldest.Value.(entry).addr)
		c.order.Remove(oldest)
	}
	c.items[addr] = c.order.PushBack(e)
}

// Lookup returns the name that last resolved to ip (an IPv4 or IPv6 address
// in text form), or "" if none did or the mapping expired.
func (c *Cache) Lookup(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[addr]
	if !ok {
		return ""
	}
	e := el.Value.(entry)
	if c.now().After(e.expires) {
		delete(c.items, addr)
		c.order.Remove(el)
		return ""
	}
	return e.name
}

// AddResponse parses a DNS response and records its address answers.
// It returns the number of addresses added.
func (c *Cache) AddResponse(msg []byte) int {
	name, answers, err := ParseResponse(msg)
	if err != nil || name == "" {
		return 0
	}
	for _, a := range answers {
		c.Add(a.Addr, name, a.TTL)
	}
	return len(answers)
}
