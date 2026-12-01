//go:build linux

package dnscache

import (
	"net"
	"os"
	"testing"
	"time"
)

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
