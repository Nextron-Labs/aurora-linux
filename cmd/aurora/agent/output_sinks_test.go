package agent

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

func TestFormattedOutputHookFireWritesFormattedEntry(t *testing.T) {
	var buf bytes.Buffer
	hook := &formattedOutputHook{
		formatter: &log.JSONFormatter{DisableTimestamp: true},
		writer:    &buf,
	}

	entry := &log.Entry{
		Level:   log.WarnLevel,
		Message: "test alert",
		Data:    log.Fields{"key": "value"},
	}

	if err := hook.Fire(entry); err != nil {
		t.Fatalf("Fire() error = %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, `"msg":"test alert"`) {
		t.Fatalf("expected msg in output, got %q", out)
	}
	if !strings.Contains(out, `"key":"value"`) {
		t.Fatalf("expected data field in output, got %q", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("expected newline-terminated output, got %q", out)
	}
}

func TestFormattedOutputHookFireNilHookIsNoop(t *testing.T) {
	var hook *formattedOutputHook
	entry := &log.Entry{Level: log.InfoLevel, Message: "test"}
	// Should not panic.
	if err := hook.Fire(entry); err != nil {
		t.Fatalf("Fire() on nil hook error = %v", err)
	}
}

func TestFormattedOutputHookLevelsReturnsAll(t *testing.T) {
	hook := &formattedOutputHook{}
	levels := hook.Levels()
	if len(levels) == 0 {
		t.Fatal("Levels() returned empty slice")
	}
	// Should include at least info, warn, error.
	found := make(map[log.Level]bool)
	for _, l := range levels {
		found[l] = true
	}
	for _, want := range []log.Level{log.InfoLevel, log.WarnLevel, log.ErrorLevel} {
		if !found[want] {
			t.Fatalf("Levels() missing %v", want)
		}
	}
}

// --- network sink helpers ---

// testSinkOptions keeps every wait in the tests short.
func testSinkOptions() networkSinkOptions {
	o := defaultNetworkSinkOptions()
	o.queueMessages = 64
	o.dialTimeout = time.Second
	o.stallTimeout = 200 * time.Millisecond
	o.flushTimeout = 2 * time.Second
	o.backoffMin = 5 * time.Millisecond
	o.backoffMax = 20 * time.Millisecond
	return o
}

func newTestSink(t *testing.T, network, target string, opts networkSinkOptions) *networkSink {
	t.Helper()
	s, err := newNetworkSinkWithOptions(network, target, opts)
	if err != nil {
		t.Fatalf("newNetworkSinkWithOptions() error = %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// hangingDial never connects, like a target whose firewall drops SYNs.
func hangingDial(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// neverReadingDial connects to a peer that never reads: every write blocks
// until its deadline.
func neverReadingDial(t *testing.T) func(context.Context, string, string) (net.Conn, error) {
	var mu sync.Mutex
	var peers []net.Conn
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, p := range peers {
			_ = p.Close()
		}
	})
	return func(context.Context, string, string) (net.Conn, error) {
		c, p := net.Pipe()
		mu.Lock()
		peers = append(peers, p)
		mu.Unlock()
		return c, nil
	}
}

// tcpReceiver accepts TCP connections and collects everything they send.
type tcpReceiver struct {
	ln    net.Listener
	mu    sync.Mutex
	buf   bytes.Buffer
	conns []net.Conn
	wg    sync.WaitGroup
}

func startTCPReceiver(t *testing.T) *tcpReceiver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	r := &tcpReceiver{ln: ln}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, conn)
			r.mu.Unlock()
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				b := make([]byte, 4096)
				for {
					n, err := conn.Read(b)
					r.mu.Lock()
					r.buf.Write(b[:n])
					r.mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		r.mu.Lock()
		for _, c := range r.conns {
			_ = c.Close()
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
	return r
}

func (r *tcpReceiver) received() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func (r *tcpReceiver) waitFor(t *testing.T, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := r.received()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("receiver got %q, want %q", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fakeTarget hands out scripted connections and records what each received.
type fakeTarget struct {
	mu    sync.Mutex
	dials int
	got   map[int]*bytes.Buffer
	// write decides how connection number conn (from 1) takes p; nil takes
	// everything.
	write func(conn int, p []byte) (int, error)
}

func (f *fakeTarget) dial(context.Context, string, string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dials++
	return &fakeConn{target: f, n: f.dials}, nil
}

func (f *fakeTarget) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func (f *fakeTarget) received(conn int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.got[conn]; b != nil {
		return b.String()
	}
	return ""
}

type fakeConn struct {
	net.Conn // nil: the sink only uses the methods below
	target   *fakeTarget
	n        int
}

func (c *fakeConn) Write(p []byte) (int, error) {
	f := c.target
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := len(p), error(nil)
	if f.write != nil {
		n, err = f.write(c.n, p)
	}
	if f.got == nil {
		f.got = map[int]*bytes.Buffer{}
	}
	if f.got[c.n] == nil {
		f.got[c.n] = &bytes.Buffer{}
	}
	f.got[c.n].Write(p[:n])
	return n, err
}

func (c *fakeConn) Close() error                     { return nil }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

var errReset = &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.ECONNRESET)}

func alertLine(i int) string { return fmt.Sprintf("alert %03d\n", i) }

// --- network sink tests ---

func TestNetworkSinkTCPDeliversInOrderAndCloseFlushes(t *testing.T) {
	r := startTCPReceiver(t)
	s := newTestSink(t, "tcp", r.ln.Addr().String(), testSinkOptions())

	// One buffer reused for every Write: the sink must copy what it queues.
	var buf []byte
	var want strings.Builder
	for i := 0; i < 50; i++ {
		buf = append(buf[:0], alertLine(i)...)
		n, err := s.Write(buf)
		if err != nil || n != len(buf) {
			t.Fatalf("Write() = %d, %v; want %d, nil", n, err, len(buf))
		}
		want.WriteString(alertLine(i))
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	r.waitFor(t, want.String(), 5*time.Second)
	if d := s.Dropped(); d != 0 {
		t.Fatalf("Dropped() = %d, want 0", d)
	}
}

func TestNetworkSinkUDPWriteAndClose(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket() error = %v", err)
	}
	defer pc.Close()

	var received bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		received.Write(buf[:n])
	}()

	s := newTestSink(t, "udp", pc.LocalAddr().String(), testSinkOptions())
	payload := []byte("udp alert\n")
	if n, err := s.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write() = %d, %v; want %d, nil", n, err, len(payload))
	}

	<-readDone
	if got := received.String(); got != string(payload) {
		t.Fatalf("received %q, want %q", got, string(payload))
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestNetworkSinkCloseIsIdempotentAndLaterWritesAreCounted(t *testing.T) {
	r := startTCPReceiver(t)
	s := newTestSink(t, "tcp", r.ln.Addr().String(), testSinkOptions())
	_, _ = s.Write([]byte("x\n"))

	if err := s.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	// A straggler after shutdown must neither panic nor vanish silently.
	if n, err := s.Write([]byte("late\n")); err != nil || n != 5 {
		t.Fatalf("Write() after Close = %d, %v; want 5, nil", n, err)
	}
	if d := s.Dropped(); d != 1 {
		t.Fatalf("Dropped() = %d, want 1 (the write after Close)", d)
	}
	r.waitFor(t, "x\n", 5*time.Second)
}

func TestNewNetworkSinkRejectsUnsupportedProtocol(t *testing.T) {
	_, err := newNetworkSink("unix", "/tmp/test.sock")
	if err == nil {
		t.Fatal("expected error for unsupported network protocol")
	}
	if !strings.Contains(err.Error(), "unsupported network") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNetworkSinkConnectsOnFirstAlert(t *testing.T) {
	f := &fakeTarget{}
	opts := testSinkOptions()
	opts.dial = f.dial
	s := newTestSink(t, "tcp", "siem:514", opts)

	time.Sleep(20 * time.Millisecond)
	if n := f.dialCount(); n != 0 {
		t.Fatalf("dialed %d times before the first alert, want 0", n)
	}
	_, _ = s.Write([]byte("a\n"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if n := f.dialCount(); n != 1 {
		t.Fatalf("dialed %d times, want 1", n)
	}
}

// The regression: a target that never answers used to cost each alert a 3 s
// dial on the ring-buffer reader that logged it.
func TestNetworkSinkWriteNeverBlocksWhenTargetNeverAccepts(t *testing.T) {
	opts := testSinkOptions()
	opts.queueMessages = 16
	opts.dialTimeout = time.Hour
	opts.flushTimeout = 200 * time.Millisecond
	opts.dial = hangingDial
	s := newTestSink(t, "tcp", "192.0.2.1:514", opts)

	const n = 1000
	start := time.Now()
	for i := 0; i < n; i++ {
		_, _ = s.Write([]byte(alertLine(i)))
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("%d writes took %s; Write must not wait for the network", n, el)
	}
	// The queue holds 16 alerts and the writer at most one more.
	if d := s.Dropped(); d < n-17 || d > n-16 {
		t.Fatalf("Dropped() = %d, want %d or %d", d, n-17, n-16)
	}

	start = time.Now()
	err := s.Close()
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Close() took %s, want about the 200ms flush timeout", el)
	}
	if err == nil || !strings.Contains(err.Error(), "not delivered") {
		t.Fatalf("Close() error = %v, want the undelivered alerts reported", err)
	}
	if d := s.Dropped(); d != n {
		t.Fatalf("Dropped() after Close = %d, want %d", d, n)
	}
}

func TestNetworkSinkWriteNeverBlocksWhenTargetNeverReads(t *testing.T) {
	opts := testSinkOptions()
	opts.queueMessages = 16
	opts.stallTimeout = 50 * time.Millisecond
	opts.flushTimeout = 200 * time.Millisecond
	opts.dial = neverReadingDial(t)
	s := newTestSink(t, "tcp", "siem:514", opts)

	const n = 1000
	start := time.Now()
	for i := 0; i < n; i++ {
		_, _ = s.Write([]byte(alertLine(i)))
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("%d writes took %s; Write must not wait for the network", n, el)
	}
	if d := s.Dropped(); d < n-17 || d > n-16 {
		t.Fatalf("Dropped() = %d, want %d or %d", d, n-17, n-16)
	}

	start = time.Now()
	_ = s.Close()
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Close() took %s, want about the 200ms flush timeout", el)
	}
	if d := s.Dropped(); d != n {
		t.Fatalf("Dropped() after Close = %d, want %d", d, n)
	}
}

func TestNetworkSinkQueueIsBoundedInBytes(t *testing.T) {
	opts := testSinkOptions()
	opts.queueMessages = 1000
	opts.queueBytes = 100
	opts.flushTimeout = 50 * time.Millisecond
	opts.dialTimeout = time.Hour
	opts.dial = hangingDial
	s := newTestSink(t, "tcp", "192.0.2.1:514", opts)

	for i := 0; i < 50; i++ {
		_, _ = s.Write([]byte(alertLine(i))) // 10 bytes each
	}
	// Ten alerts fill the 100 bytes, counting the one the writer holds.
	if d := s.Dropped(); d != 40 {
		t.Fatalf("Dropped() = %d, want 40", d)
	}
}

func TestNetworkSinkResumesInOrderAfterReceiverReturns(t *testing.T) {
	r := startTCPReceiver(t)
	var up atomic.Bool
	var refused atomic.Int32
	opts := testSinkOptions()
	opts.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if !up.Load() {
			refused.Add(1)
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	s := newTestSink(t, "tcp", r.ln.Addr().String(), opts)

	var want strings.Builder
	for i := 0; i < 10; i++ {
		_, _ = s.Write([]byte(alertLine(i)))
		want.WriteString(alertLine(i))
	}
	deadline := time.Now().Add(5 * time.Second)
	for refused.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d dial attempts while the receiver was down", refused.Load())
		}
		time.Sleep(time.Millisecond)
	}

	up.Store(true)
	for i := 10; i < 20; i++ {
		_, _ = s.Write([]byte(alertLine(i)))
		want.WriteString(alertLine(i))
	}
	// Before Close: delivery resumes on its own, in order, nothing lost.
	r.waitFor(t, want.String(), 5*time.Second)
	if d := s.Dropped(); d != 0 {
		t.Fatalf("Dropped() = %d, want 0", d)
	}
}

func TestNetworkSinkReconnectsAfterServerDrop(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	addr := ln1.Addr().String()
	dropped := make(chan struct{})
	go func() {
		conn, err := ln1.Accept()
		if err == nil {
			_ = conn.Close()
		}
		close(dropped)
	}()

	s := newTestSink(t, "tcp", addr, testSinkOptions())
	_, _ = s.Write([]byte("first\n"))
	<-dropped
	_ = ln1.Close()
	time.Sleep(50 * time.Millisecond)

	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("could not rebind %s: %v", addr, err)
	}
	var mu sync.Mutex
	var received bytes.Buffer
	go func() {
		for {
			conn, err := ln2.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				b := make([]byte, 4096)
				for {
					n, err := conn.Read(b)
					mu.Lock()
					received.Write(b[:n])
					mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	defer ln2.Close()

	_, _ = s.Write([]byte("after reconnect\n"))
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := received.String()
		mu.Unlock()
		if strings.HasSuffix(got, "after reconnect\n") {
			// "first" may arrive here too if it was refused by the old
			// connection, but only as a whole line.
			for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if line != "first" && line != "after reconnect" {
					t.Fatalf("received a damaged line %q in %q", line, got)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("received %q, want it to end with the alert sent after the reconnect", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// recordingDial dials for real and hands out the latest connection.
type recordingDial struct {
	mu    sync.Mutex
	conn  net.Conn
	dials int
}

func (d *recordingDial) dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil {
		d.conn = conn
		d.dials++
	}
	return conn, err
}

func (d *recordingDial) latest() (net.Conn, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conn, d.dials
}

// Many receivers hang up on a quiet connection. The write after that still
// succeeds, so the alert would be lost without an error.
func TestNetworkSinkNoticesClosedIdleConnection(t *testing.T) {
	for name, hangUp := range map[string]func(*net.TCPConn){
		"closed": func(*net.TCPConn) {},
		"reset":  func(c *net.TCPConn) { _ = c.SetLinger(0) },
		// The end of the connection comes after unread data.
		"closed after a message": func(c *net.TCPConn) { _, _ = c.Write(make([]byte, 5000)) },
	} {
		t.Run(name, func(t *testing.T) {
			status := captureStatusLog(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen() error = %v", err)
			}
			defer ln.Close()
			lines := make(chan string, 16)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					line, _ := bufio.NewReader(conn).ReadString('\n')
					hangUp(conn.(*net.TCPConn))
					_ = conn.Close()
					lines <- line
				}
			}()

			d := &recordingDial{}
			opts := testSinkOptions()
			opts.dial = d.dial
			s := newTestSink(t, "tcp", ln.Addr().String(), opts)
			const n = 5
			for i := 0; i < n; i++ {
				_, _ = s.Write([]byte(alertLine(i)))
				select {
				case got := <-lines:
					if got != alertLine(i) {
						t.Fatalf("receiver got %q, want %q", got, alertLine(i))
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("alert %d never arrived", i)
				}
				// Wait until the hang-up has reached this end.
				conn, _ := d.latest()
				for deadline := time.Now().Add(5 * time.Second); !peerClosed(conn); {
					if time.Now().After(deadline) {
						t.Fatal("peerClosed() stays false on a closed connection")
					}
					time.Sleep(time.Millisecond)
				}
			}
			if _, dials := d.latest(); dials != n {
				t.Errorf("%d connections for %d alerts", dials, n)
			}
			if d := s.Dropped(); d != 0 {
				t.Errorf("Dropped() = %d, want 0", d)
			}
			if status.Len() != 0 {
				t.Errorf("nothing was lost, but the status log has:\n%s", status)
			}
		})
	}
}

// One look must be enough, also when unread data comes before the end. On a
// socket pair, what the peer did is visible at once.
func TestPeerClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		sent  int
		close bool
	}{
		"open":              {0, false},
		"open with data":    {5000, false},
		"closed":            {0, true},
		"closed after data": {5000, true},
	} {
		t.Run(name, func(t *testing.T) {
			fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Fatalf("Socketpair() error = %v", err)
			}
			var ends [2]net.Conn
			for i, fd := range fds {
				f := os.NewFile(uintptr(fd), "socketpair")
				ends[i], err = net.FileConn(f)
				_ = f.Close()
				if err != nil {
					t.Fatalf("FileConn() error = %v", err)
				}
				t.Cleanup(func() { _ = ends[i].Close() })
			}
			if _, err := ends[1].Write(make([]byte, tc.sent)); err != nil {
				t.Fatalf("Write() error = %v", err)
			}
			if tc.close {
				_ = ends[1].Close()
			}
			if got := peerClosed(ends[0]); got != tc.close {
				t.Fatalf("peerClosed() = %v, want %v", got, tc.close)
			}
		})
	}
}

// An open connection stays in use, also when the receiver sends data.
func TestNetworkSinkKeepsOpenConnection(t *testing.T) {
	r := startTCPReceiver(t)
	d := &recordingDial{}
	opts := testSinkOptions()
	opts.dial = d.dial
	s := newTestSink(t, "tcp", r.ln.Addr().String(), opts)
	var want strings.Builder
	for i := 0; i < 20; i++ {
		_, _ = s.Write([]byte(alertLine(i)))
		want.WriteString(alertLine(i))
		r.waitFor(t, want.String(), 5*time.Second)
		r.mu.Lock()
		_, _ = r.conns[0].Write([]byte("ok\n"))
		r.mu.Unlock()
	}
	if _, dials := d.latest(); dials != 1 {
		t.Fatalf("%d connections, want 1", dials)
	}
}

// A connection that breaks after part of an alert went out must not lead to
// a truncated line followed by the whole line again.
func TestNetworkSinkDoesNotResendPartlyWrittenAlert(t *testing.T) {
	f := &fakeTarget{write: func(conn int, p []byte) (int, error) {
		if conn == 1 {
			return len(p) / 2, errReset
		}
		return len(p), nil
	}}
	opts := testSinkOptions()
	opts.dial = f.dial
	s := newTestSink(t, "tcp", "siem:514", opts)

	_, _ = s.Write([]byte("first alert\n"))
	_, _ = s.Write([]byte("second alert\n"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if got := f.received(1); got != "first " {
		t.Fatalf("connection 1 got %q, want the half that went out", got)
	}
	if got := f.received(2); got != "second alert\n" {
		t.Fatalf("connection 2 got %q, want only the second alert", got)
	}
	if d := s.Dropped(); d != 1 {
		t.Fatalf("Dropped() = %d, want 1", d)
	}
}

func TestNetworkSinkResendsAlertThatWasNotWritten(t *testing.T) {
	f := &fakeTarget{write: func(conn int, p []byte) (int, error) {
		if conn == 1 {
			return 0, errReset
		}
		return len(p), nil
	}}
	opts := testSinkOptions()
	opts.dial = f.dial
	s := newTestSink(t, "tcp", "siem:514", opts)

	_, _ = s.Write([]byte("first alert\n"))
	_, _ = s.Write([]byte("second alert\n"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := f.received(2); got != "first alert\nsecond alert\n" {
		t.Fatalf("connection 2 got %q, want both alerts in order", got)
	}
	if d := s.Dropped(); d != 0 {
		t.Fatalf("Dropped() = %d, want 0", d)
	}
}

// A receiver that reads slowly keeps its connection: the alert is finished on
// it instead of being cut off and sent again on a new one.
func TestNetworkSinkSlowReceiverKeepsConnection(t *testing.T) {
	var dials atomic.Int32
	peerGot := make(chan string, 1)
	opts := testSinkOptions()
	opts.stallTimeout = 20 * time.Millisecond
	opts.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		c, p := net.Pipe()
		go func() {
			defer p.Close()
			var got []byte
			b := make([]byte, 1)
			for {
				n, err := p.Read(b)
				got = append(got, b[:n]...)
				if err != nil {
					peerGot <- string(got)
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
		return c, nil
	}
	s := newTestSink(t, "tcp", "siem:514", opts)

	msg := strings.Repeat("x", 60) + "\n"
	_, _ = s.Write([]byte(msg))
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := <-peerGot; got != msg {
		t.Fatalf("receiver got %q, want %q", got, msg)
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("dialed %d times, want 1", n)
	}
	if d := s.Dropped(); d != 0 {
		t.Fatalf("Dropped() = %d, want 0", d)
	}
}

func TestNetworkSinkDropsOversizedDatagram(t *testing.T) {
	f := &fakeTarget{write: func(_ int, p []byte) (int, error) {
		if len(p) > 10 {
			return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("write", syscall.EMSGSIZE)}
		}
		return len(p), nil
	}}
	opts := testSinkOptions()
	opts.dial = f.dial
	s := newTestSink(t, "udp", "siem:514", opts)

	_, _ = s.Write([]byte(strings.Repeat("x", 20) + "\n"))
	_, _ = s.Write([]byte("small\n"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := f.received(2); got != "small\n" {
		t.Fatalf("got %q, want the small alert after the oversized one was dropped", got)
	}
	if d := s.Dropped(); d != 1 {
		t.Fatalf("Dropped() = %d, want 1", d)
	}
}

// Alerts logged through the match logger reach stdout at once while the
// network target hangs, and the drop warning goes to the status logger once,
// never through the match logger.
func TestNetworkSinkHookDoesNotBlockMatchLogger(t *testing.T) {
	std := log.StandardLogger()
	origOut, origFormatter, origLevel := std.Out, std.Formatter, std.Level
	var status bytes.Buffer
	std.SetOutput(&status)
	std.SetFormatter(&log.TextFormatter{DisableTimestamp: true})
	std.SetLevel(log.InfoLevel)
	t.Cleanup(func() {
		std.SetOutput(origOut)
		std.SetFormatter(origFormatter)
		std.SetLevel(origLevel)
	})

	opts := testSinkOptions()
	opts.queueMessages = 4
	opts.dialTimeout = time.Hour
	opts.flushTimeout = 50 * time.Millisecond
	opts.dial = hangingDial
	s := newTestSink(t, "tcp", "192.0.2.1:514", opts)

	var stdout bytes.Buffer
	matchLogger := log.New()
	matchLogger.SetOutput(&stdout)
	matchLogger.SetFormatter(&log.JSONFormatter{})
	matchLogger.AddHook(&formattedOutputHook{formatter: &log.JSONFormatter{}, writer: s})

	const n = 100
	start := time.Now()
	for i := 0; i < n; i++ {
		matchLogger.WithField("i", i).Warn("Sigma match")
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("%d alerts took %s to log", n, el)
	}
	_ = s.Close()

	if got := strings.Count(stdout.String(), "Sigma match"); got != n {
		t.Fatalf("stdout has %d alerts, want %d", got, n)
	}
	if strings.Contains(stdout.String(), "Dropping") {
		t.Fatal("the drop warning went through the match logger")
	}
	if got := strings.Count(status.String(), "Dropping alerts for the TCP target"); got != 1 {
		t.Fatalf("status log has %d drop warnings, want 1:\n%s", got, status.String())
	}
}

func TestNetworkSinkNoGoroutineLeakAfterClose(t *testing.T) {
	before := runtime.NumGoroutine()

	var sinks []*networkSink
	for _, dial := range []func(context.Context, string, string) (net.Conn, error){
		hangingDial,
		neverReadingDial(t),
		(&fakeTarget{}).dial,
	} {
		opts := testSinkOptions()
		opts.dialTimeout = time.Hour
		opts.stallTimeout = time.Hour
		opts.flushTimeout = 50 * time.Millisecond
		opts.dial = dial
		s, err := newNetworkSinkWithOptions("tcp", "siem:514", opts)
		if err != nil {
			t.Fatalf("newNetworkSinkWithOptions() error = %v", err)
		}
		for i := 0; i < 10; i++ {
			_, _ = s.Write([]byte(alertLine(i)))
		}
		sinks = append(sinks, s)
	}
	for _, s := range sinks {
		_ = s.Close()
		select {
		case <-s.done:
		default:
			t.Fatal("writer goroutine still running after Close")
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines: %d before, %d after Close", before, runtime.NumGoroutine())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConfigureLoggingRegistersOutputStats(t *testing.T) {
	params := DefaultParameters()
	params.TCPTarget = "127.0.0.1:1"
	params.UDPTarget = "127.0.0.1:1"
	params.LogFile = filepath.Join(t.TempDir(), "aurora.log")
	a := New(params)
	if _, err := a.configureLogging(); err != nil {
		t.Fatalf("configureLogging() error = %v", err)
	}
	defer a.closeOutputs()

	if len(a.netSinks) != 2 {
		t.Fatalf("netSinks = %d, want 2", len(a.netSinks))
	}
	fields := log.Fields{}
	a.addOutputStats(fields)
	for _, key := range []string{"logfile_alerts_dropped", "tcp_alerts_dropped", "udp_alerts_dropped"} {
		if v, ok := fields[key]; !ok || v != uint64(0) {
			t.Fatalf("stats field %s = %v (present %v), want 0", key, v, ok)
		}
	}
}

// Before Aurora exits on its own (blind event source), the queued alert that
// explains the exit must reach the network targets.
func TestCloseNetworkSinksDeliversQueuedAlerts(t *testing.T) {
	f := &fakeTarget{}
	opts := testSinkOptions()
	opts.dial = f.dial
	s := newTestSink(t, "tcp", "siem:514", opts)
	a := &Agent{netSinks: []*networkSink{s}}

	_, _ = s.Write([]byte("blind-source alert\n"))
	a.closeNetworkSinks()

	if got := f.received(1); got != "blind-source alert\n" {
		t.Fatalf("target got %q, want the queued alert", got)
	}
}

// Shutdown flushes the network targets before the final statistics, so
// alerts lost in the flush are counted there.
func TestShutdownFlushesNetworkSinksBeforeFinalStatistics(t *testing.T) {
	std := log.StandardLogger()
	origOut, origFormatter, origLevel := std.Out, std.Formatter, std.Level
	var status bytes.Buffer
	std.SetOutput(&status)
	std.SetFormatter(&log.JSONFormatter{})
	std.SetLevel(log.InfoLevel)
	t.Cleanup(func() {
		std.SetOutput(origOut)
		std.SetFormatter(origFormatter)
		std.SetLevel(origLevel)
	})

	opts := testSinkOptions()
	opts.dialTimeout = time.Hour
	opts.flushTimeout = 50 * time.Millisecond
	opts.dial = hangingDial
	s, err := newNetworkSinkWithOptions("tcp", "192.0.2.1:514", opts)
	if err != nil {
		t.Fatalf("newNetworkSinkWithOptions() error = %v", err)
	}
	a := &Agent{closers: []func() error{s.Close}, netSinks: []*networkSink{s}}
	_, _ = s.Write([]byte("queued alert\n"))

	a.shutdown()

	select {
	case <-s.done:
	default:
		t.Fatal("shutdown did not close the network sink")
	}
	var final string
	for _, line := range strings.Split(status.String(), "\n") {
		if strings.Contains(line, "Final statistics") {
			final = line
		}
	}
	if !strings.Contains(final, `"tcp_alerts_dropped":1`) {
		t.Fatalf("final statistics %q lack tcp_alerts_dropped=1", final)
	}
}

func TestResolveOutputFormatDefaults(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		jsonFall bool
		want     string
		wantErr  bool
	}{
		{name: "empty_no_json", value: "", jsonFall: false, want: outputFormatSyslog},
		{name: "empty_json_fallback", value: "", jsonFall: true, want: outputFormatJSON},
		{name: "explicit_syslog", value: "syslog", jsonFall: true, want: outputFormatSyslog},
		{name: "explicit_json", value: "json", jsonFall: false, want: outputFormatJSON},
		{name: "invalid", value: "xml", jsonFall: false, want: "", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveOutputFormat(tc.value, tc.jsonFall)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("resolveOutputFormat(%q, %v) = %q, want %q", tc.value, tc.jsonFall, got, tc.want)
			}
		})
	}
}

func TestFormatterForOutputFormat(t *testing.T) {
	jsonF := formatterForOutputFormat(outputFormatJSON)
	if jsonF == nil {
		t.Fatal("expected non-nil formatter for json")
	}

	syslogF := formatterForOutputFormat(outputFormatSyslog)
	if syslogF == nil {
		t.Fatal("expected non-nil formatter for syslog")
	}
	line, err := syslogF.Format(&log.Entry{Level: log.InfoLevel, Message: "x"})
	if err != nil || !strings.HasPrefix(string(line), "<14>1 ") {
		t.Errorf("syslog line = %q, %v; want facility user (<14>1)", line, err)
	}

	// Unknown should default to syslog.
	defaultF := formatterForOutputFormat("unknown")
	if defaultF == nil {
		t.Fatal("expected non-nil default formatter")
	}
}
