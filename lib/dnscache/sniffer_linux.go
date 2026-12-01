//go:build linux

package dnscache

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Sniffer reads DNS responses (UDP from port 53) on every interface of the
// host's network namespace, loopback included, and adds their answers to a
// Cache. It needs CAP_NET_RAW. A classic BPF socket filter drops all other
// packets in the kernel.
type Sniffer struct {
	cache   *Cache
	fds     []int
	stop    atomic.Bool
	wg      sync.WaitGroup
	added   atomic.Uint64
	packets atomic.Uint64
}

// Classic BPF filters, run on packets that start at the network header
// (AF_PACKET, SOCK_DGRAM).
var (
	// IPv4, UDP, not a fragment, source port 53.
	filterIPv4 = []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 9},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 6, K: 17},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jt: 4, Jf: 0, K: 0x3fff},
		{Code: unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH, K: 0},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 53},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	// IPv6, next header UDP, source port 53.
	filterIPv6 = []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 6},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: 17},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 40},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: 53},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Start opens the packet sockets and starts reading. It fails only if no
// socket could be opened (e.g. without CAP_NET_RAW).
func Start(cache *Cache) (*Sniffer, error) {
	s := &Sniffer{cache: cache}
	var errs []error
	for _, p := range []struct {
		proto  uint16
		filter []unix.SockFilter
	}{{unix.ETH_P_IP, filterIPv4}, {unix.ETH_P_IPV6, filterIPv6}} {
		fd, err := openSocket(p.proto, p.filter)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.fds = append(s.fds, fd)
	}
	if len(s.fds) == 0 {
		return nil, errors.Join(errs...)
	}
	for _, fd := range s.fds {
		s.wg.Add(1)
		go s.read(fd)
	}
	return s, nil
}

func openSocket(proto uint16, filter []unix.SockFilter) (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(proto)))
	if err != nil {
		return -1, fmt.Errorf("packet socket: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("attaching the DNS filter: %w", err)
	}
	// Wake up regularly so Close does not wait for the next DNS packet.
	tv := unix.Timeval{Usec: 500_000}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("setting the receive timeout: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	return fd, nil
}

func (s *Sniffer) read(fd int) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for !s.stop.Load() {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		// Packets that arrived before the filter was attached are not
		// filtered, so check the port here too.
		port, payload, ok := UDPPayload(buf[:n])
		if !ok || port != 53 {
			continue
		}
		s.packets.Add(1)
		s.added.Add(uint64(s.cache.AddResponse(payload)))
	}
}

// Stats returns the number of DNS responses read and addresses added.
func (s *Sniffer) Stats() (responses, addresses uint64) {
	return s.packets.Load(), s.added.Load()
}

// Close stops reading and closes the sockets.
func (s *Sniffer) Close() {
	if s.stop.Swap(true) {
		return
	}
	s.wg.Wait()
	for _, fd := range s.fds {
		unix.Close(fd)
	}
}
