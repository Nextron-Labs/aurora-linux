//go:build !linux

package dnscache

import "errors"

// Sniffer is only available on Linux.
type Sniffer struct{}

// Start is only available on Linux.
func Start(*Cache) (*Sniffer, error) {
	return nil, errors.New("DNS correlation needs Linux packet sockets")
}

// Stats returns zeros.
func (*Sniffer) Stats() (responses, addresses uint64) { return 0, 0 }

// Close does nothing.
func (*Sniffer) Close() {}
