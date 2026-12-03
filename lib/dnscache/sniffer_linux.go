//go:build linux

package dnscache

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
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
	done    chan struct{} // closed by Close, ends a backoff wait
	wg      sync.WaitGroup
	added   atomic.Uint64
	packets atomic.Uint64
}

// After a failed read the reader waits before it tries again, doubling the
// wait from minBackoff up to maxBackoff while the reads keep failing. It
// warns at most once per warnInterval. Variables for the tests.
var (
	minBackoff   = 100 * time.Millisecond
	maxBackoff   = 10 * time.Second
	warnInterval = time.Minute
)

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
// socket could be opened (e.g. without CAP_NET_RAW); if only the IPv4 or the
// IPv6 socket could, it logs a warning.
func Start(cache *Cache) (*Sniffer, error) {
	s := &Sniffer{cache: cache, done: make(chan struct{})}
	var errs []error
	var families []string
	for _, p := range []struct {
		family string
		proto  uint16
		filter []unix.SockFilter
	}{{"IPv4", unix.ETH_P_IP, filterIPv4}, {"IPv6", unix.ETH_P_IPV6, filterIPv6}} {
		fd, err := openSocket(p.proto, p.filter)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.family, err))
			continue
		}
		s.fds = append(s.fds, fd)
		families = append(families, p.family)
	}
	if len(s.fds) == 0 {
		return nil, errors.Join(errs...)
	}
	if len(errs) > 0 {
		log.WithError(errors.Join(errs...)).Warnf("DNS correlation reads only DNS responses sent over %s; responses sent over the other IP version are not seen, so connections to the addresses they resolve get no DestinationHostname", families[0])
	}
	for i, fd := range s.fds {
		s.wg.Add(1)
		go s.read(fd, families[i])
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

func (s *Sniffer) read(fd int, family string) {
	defer s.wg.Done()
	s.readLoop(family, func(buf []byte) (int, error) {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		return n, err
	})
}

// readLoop reads packets with recv until Close. EAGAIN (the receive timeout)
// and EINTR are expected. Any other error is logged and the read retried
// after a backoff, so a lasting error neither ends DNS correlation silently
// nor spins.
func (s *Sniffer) readLoop(family string, recv func([]byte) (int, error)) {
	buf := make([]byte, 65536)
	var backoff time.Duration
	var failures int
	var warned bool          // the current run of failures was logged as a warning
	var lastWarned time.Time // when a run of failures was last logged as a warning
	for !s.stop.Load() {
		n, err := recv(buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if failures++; failures == 1 {
				entry := log.WithError(err).WithField("family", family)
				if warned = time.Since(lastWarned) >= warnInterval; warned {
					lastWarned = time.Now()
					entry.Warn("DNS correlation: reading DNS responses failed; retrying with backoff. Until it recovers, network events get no new DestinationHostname")
				} else {
					entry.Debug("DNS correlation: reading DNS responses failed again; retrying with backoff")
				}
			}
			backoff = min(max(2*backoff, minBackoff), maxBackoff)
			if !s.wait(backoff) {
				return
			}
			continue
		}
		if failures > 0 {
			entry := log.WithFields(log.Fields{"family": family, "failed_reads": failures})
			if warned {
				entry.Info("DNS correlation: reading DNS responses again")
			} else {
				entry.Debug("DNS correlation: reading DNS responses again")
			}
			failures, backoff = 0, 0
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

// wait sleeps for d and reports whether the sniffer is still running.
func (s *Sniffer) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.done:
		return false
	case <-t.C:
		return true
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
	close(s.done)
	s.wg.Wait()
	for _, fd := range s.fds {
		unix.Close(fd)
	}
}
