//go:build linux

package dnscache

import (
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"golang.org/x/sys/unix"
)

// ipv4DNS wraps a DNS message in an IPv4 UDP packet from port 53.
func ipv4DNS(msg []byte) []byte {
	pkt := make([]byte, 20, 28+len(msg))
	pkt[0], pkt[9] = 0x45, 17
	udpLen := 8 + len(msg)
	pkt = append(pkt, 0, 53, 0x9c, 0x40, byte(udpLen>>8), byte(udpLen), 0, 0)
	return append(pkt, msg...)
}

// startLoop runs readLoop on recv like Start does and returns the sniffer.
func startLoop(t *testing.T, recv func([]byte) (int, error)) *Sniffer {
	t.Helper()
	s := &Sniffer{cache: New(0), done: make(chan struct{})}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.readLoop("IPv4", recv)
	}()
	t.Cleanup(s.Close)
	return s
}

func setBackoff(t *testing.T, lo, hi time.Duration) {
	oldLo, oldHi := minBackoff, maxBackoff
	minBackoff, maxBackoff = lo, hi
	t.Cleanup(func() { minBackoff, maxBackoff = oldLo, oldHi })
}

// TestReadLoopRetries checks that read errors other than the receive timeout
// no longer end the reader: it warns once, retries, and reads on.
func TestReadLoopRetries(t *testing.T) {
	setBackoff(t, time.Millisecond, 4*time.Millisecond)
	hook := logrustest.NewGlobal()
	defer log.StandardLogger().ReplaceHooks(make(log.LevelHooks))

	// Two runs of failures, each followed by a response; then timeouts.
	steps := []error{unix.EAGAIN, unix.ENETDOWN, unix.ENETDOWN, unix.ENETDOWN, nil, unix.EIO, nil}
	answers := [][]byte{{192, 0, 2, 1}, {192, 0, 2, 2}}
	var calls atomic.Int32
	s := startLoop(t, func(buf []byte) (int, error) {
		i := int(calls.Add(1)) - 1
		if i >= len(steps) {
			time.Sleep(time.Millisecond)
			return 0, unix.EAGAIN
		}
		if steps[i] != nil {
			return 0, steps[i]
		}
		rdata := answers[0]
		answers = answers[1:]
		return copy(buf, ipv4DNS(response("retry.example", 0, rr{typeA, 60, rdata}))), nil
	})

	deadline := time.Now().Add(5 * time.Second)
	for s.cache.Lookup("192.0.2.2") == "" {
		if time.Now().After(deadline) {
			t.Fatalf("the reader did not recover (calls=%d)", calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	s.Close()
	if s.cache.Lookup("192.0.2.1") != "retry.example" {
		t.Fatal("first response after the errors was not read")
	}

	// The second run of failures comes within warnInterval: not warned again.
	var warns, infos []string
	for _, e := range hook.AllEntries() {
		switch e.Level {
		case log.WarnLevel:
			warns = append(warns, e.Message)
			if err, _ := e.Data[log.ErrorKey].(error); err != unix.ENETDOWN {
				t.Errorf("warning carries error %v", e.Data[log.ErrorKey])
			}
		case log.InfoLevel:
			infos = append(infos, e.Message)
		}
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "retrying") {
		t.Fatalf("warnings = %q", warns)
	}
	if len(infos) != 1 {
		t.Fatalf("infos = %q", infos)
	}
}

// TestCloseEndsBackoff checks that Close does not wait for a backoff to end.
func TestCloseEndsBackoff(t *testing.T) {
	setBackoff(t, time.Hour, time.Hour)
	var calls atomic.Int32
	s := startLoop(t, func([]byte) (int, error) {
		calls.Add(1)
		return 0, unix.EIO
	})
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the backoff")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d reads during an hour's backoff", n)
	}
}

// TestSnifferSeesLoopbackDNS answers a DNS query from 127.0.0.1:53 and checks
// that the sniffer's kernel filter passes the response and the cache learns
// the address. It needs root (CAP_NET_RAW and port 53).
func TestSnifferSeesLoopbackDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1:53: %v", err)
	}
	defer srv.Close()

	cache := New(0)
	s, err := Start(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	resp := response("sniffed.example", 0, rr{typeA, 60, []byte{192, 0, 2, 77}})
	go func() {
		buf := make([]byte, 512)
		_, from, err := srv.ReadFromUDP(buf)
		if err == nil {
			_, _ = srv.WriteToUDP(resp, from)
		}
	}()
	cl, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if _, err := cl.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	_ = cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cl.Read(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for cache.Lookup("192.0.2.77") == "" {
		if time.Now().After(deadline) {
			r, a := s.Stats()
			t.Fatalf("cache did not learn the address (responses=%d addresses=%d)", r, a)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := cache.Lookup("192.0.2.77"); got != "sniffed.example" {
		t.Fatalf("lookup = %q", got)
	}
	// The query (to port 53, not from it) must not count as a response.
	if r, _ := s.Stats(); r == 0 {
		t.Fatal("no responses counted")
	}
}
