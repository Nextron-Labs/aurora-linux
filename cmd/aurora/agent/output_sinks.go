package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	log "github.com/sirupsen/logrus"
)

// formattedOutputHook gives every alert to one output. The writer must not
// return errors: logrus stops at the first hook that fails, so the outputs
// after it would miss the alert too.
type formattedOutputHook struct {
	formatter log.Formatter
	writer    io.Writer
}

func (h *formattedOutputHook) Levels() []log.Level {
	return log.AllLevels
}

func (h *formattedOutputHook) Fire(entry *log.Entry) error {
	if h == nil || h.formatter == nil || h.writer == nil {
		return nil
	}

	line, err := h.formatter.Format(entry)
	if err != nil {
		return err
	}
	_, err = h.writer.Write(line)
	return err
}

func formatterForOutputFormat(format string) log.Formatter {
	switch format {
	case outputFormatJSON:
		return &logging.JSONFormatter{}
	default:
		return &logging.SyslogFormatter{AppName: "aurora"}
	}
}

// networkSinkOptions are the limits and timeouts of a network sink.
type networkSinkOptions struct {
	// queueMessages and queueBytes bound the alerts held for a target that
	// is slow or down; alerts beyond either limit are dropped and counted.
	queueMessages int
	queueBytes    int64
	dialTimeout   time.Duration
	// stallTimeout replaces a TCP connection that accepted no data for this
	// long. A receiver that is slow but still reading never trips it.
	stallTimeout time.Duration
	// flushTimeout is how long Close waits for queued alerts to go out.
	flushTimeout time.Duration
	backoffMin   time.Duration
	backoffMax   time.Duration
	// warnInterval rate-limits the "dropping alerts" warning.
	warnInterval time.Duration
	// dial opens the connection; tests replace it.
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func defaultNetworkSinkOptions() networkSinkOptions {
	return networkSinkOptions{
		queueMessages: 4096,
		queueBytes:    8 << 20,
		dialTimeout:   3 * time.Second,
		stallTimeout:  30 * time.Second,
		// Two targets close one after the other: 2 x 2 s stays well inside
		// the shutdown budget (providerDrainTimeout).
		flushTimeout: 2 * time.Second,
		backoffMin:   500 * time.Millisecond,
		backoffMax:   30 * time.Second,
		warnInterval: time.Minute,
		dial:         (&net.Dialer{}).DialContext,
	}
}

// networkSink sends alerts to a --tcp-target or --udp-target. The match
// logger calls Write from the goroutines that drain the kernel ring buffers,
// so Write never waits for the network: it puts the line into a bounded
// queue and returns. One writer goroutine per sink sends the queue in order,
// reconnecting with backoff while the target is unreachable. When the queue
// is full, new alerts are dropped and counted (Dropped).
type networkSink struct {
	network string
	target  string
	label   string // "TCP" or "UDP", for status messages
	opts    networkSinkOptions

	queue       chan []byte
	queuedBytes atomic.Int64

	// mu orders Write against Close: Write holds it shared while queueing,
	// so nothing can be queued after Close set closed and the writer's final
	// drain is complete.
	mu     sync.RWMutex
	closed bool

	closing   chan struct{} // closed by Close: send what is queued, then stop
	stopCtx   context.Context
	stop      context.CancelFunc // flush time is up: abandon everything
	done      chan struct{}      // closed when the writer goroutine returned
	closeOnce sync.Once

	dropped  atomic.Uint64
	lastWarn atomic.Int64 // unix nanoseconds of the last drop warning

	// Owned by the writer goroutine.
	conn      net.Conn
	unwatch   func() bool // stops the stopCtx watch on conn
	backoff   time.Duration
	retryAt   time.Time
	failing   bool
	abandoned uint64 // queued alerts not sent because the flush time ran out; read after done
}

var _ io.Writer = (*networkSink)(nil)

func newNetworkSink(network string, target string) (*networkSink, error) {
	return newNetworkSinkWithOptions(network, target, defaultNetworkSinkOptions())
}

func newNetworkSinkWithOptions(network string, target string, opts networkSinkOptions) (*networkSink, error) {
	switch network {
	case "tcp", "udp":
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	if opts.queueMessages < 1 {
		opts.queueMessages = 1
	}
	if opts.dial == nil {
		opts.dial = (&net.Dialer{}).DialContext
	}

	s := &networkSink{
		network: network,
		target:  target,
		label:   strings.ToUpper(network),
		opts:    opts,
		queue:   make(chan []byte, opts.queueMessages),
		closing: make(chan struct{}),
		done:    make(chan struct{}),
		backoff: opts.backoffMin,
	}
	s.stopCtx, s.stop = context.WithCancel(context.Background())
	go s.run()
	return s, nil
}

// Write queues one formatted alert and returns at once. It never fails: an
// alert that does not fit into the queue is dropped and counted. An error
// would make logrus skip the hooks after this one and print a line to
// stderr for every alert.
func (s *networkSink) Write(p []byte) (int, error) {
	s.mu.RLock()
	closed := s.closed
	queued := !closed && s.enqueue(p)
	s.mu.RUnlock()

	switch {
	case queued:
	case closed:
		// Only a straggler after shutdown gets here: count it, but without
		// the "unreachable or too slow" warning.
		s.dropped.Add(1)
	default:
		s.drop()
	}
	return len(p), nil
}

func (s *networkSink) enqueue(p []byte) bool {
	n := int64(len(p))
	if s.queuedBytes.Add(n) > s.opts.queueBytes {
		s.queuedBytes.Add(-n)
		return false
	}
	select {
	case s.queue <- append([]byte(nil), p...): // Write must not keep p
		return true
	default:
		s.queuedBytes.Add(-n)
		return false
	}
}

// drop counts one lost alert and warns on the status logger, at most once
// per warnInterval. It can run inside the match logger's hook, so it must
// never log through the match logger.
func (s *networkSink) drop() {
	total := s.dropped.Add(1)
	now := time.Now().UnixNano()
	last := s.lastWarn.Load()
	if last != 0 && now-last < int64(s.opts.warnInterval) {
		return
	}
	if !s.lastWarn.CompareAndSwap(last, now) {
		return
	}
	log.WithFields(log.Fields{
		"target":         s.target,
		"alerts_dropped": total,
	}).Warnf("Dropping alerts for the %s target because it is unreachable or too slow", s.label)
}

// Dropped returns how many alerts this sink lost: the queue was full, the
// connection broke while the alert was being written, or the flush time ran
// out at shutdown.
func (s *networkSink) Dropped() uint64 {
	return s.dropped.Load()
}

// Close sends what is queued, waiting at most flushTimeout, then closes the
// connection. It is safe to call more than once.
func (s *networkSink) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.closing)

		timer := time.NewTimer(s.opts.flushTimeout)
		defer timer.Stop()
		select {
		case <-s.done:
		case <-timer.C:
			s.stop()
			<-s.done // every blocking step of the writer watches stopCtx
			if s.abandoned > 0 {
				err = fmt.Errorf("%d queued alert(s) for the %s target %q were not delivered within %s",
					s.abandoned, s.label, s.target, s.opts.flushTimeout)
			}
		}
		s.stop()
	})
	return err
}

// run is the writer goroutine: it sends queued alerts in order until Close.
func (s *networkSink) run() {
	defer close(s.done)
	defer s.closeConn()
	for {
		select {
		case msg := <-s.queue:
			s.send(msg)
		case <-s.closing:
			for {
				select {
				case msg := <-s.queue:
					s.send(msg)
				default:
					return
				}
			}
		}
	}
}

// send delivers msg, reconnecting with backoff, until it is written, until
// it can never be written, or until the flush time at shutdown ran out.
func (s *networkSink) send(msg []byte) {
	defer s.queuedBytes.Add(-int64(len(msg)))
	// Only for a connection that has already carried an alert: a receiver that
	// hangs up at once must not lead to one new connection after the other.
	if s.network == "tcp" && s.conn != nil && peerClosed(s.conn) {
		log.WithField("target", s.target).Debugf("%s alert target closed the connection; reconnecting", s.label)
		s.closeConn()
	}
	for {
		if s.stopCtx.Err() != nil {
			s.dropped.Add(1)
			s.abandoned++
			return
		}
		if s.conn == nil && !s.connect() {
			continue
		}

		n, err := s.writeMessage(msg)
		if err == nil {
			s.delivered()
			return
		}
		s.fail(err)
		switch {
		case s.stopCtx.Err() != nil:
			// Counted at the top of the loop.
		case n > 0:
			// Part of the line may already be at the receiver. Sending it
			// again on a new connection would put a truncated line and a
			// duplicate into its stream, so the alert is dropped instead.
			s.drop()
			return
		case errors.Is(err, syscall.EMSGSIZE):
			// A UDP datagram too large for the path: retrying cannot help.
			s.drop()
			return
		}
	}
}

// connect waits out the backoff, then dials. It reports whether a
// connection is open.
func (s *networkSink) connect() bool {
	if wait := time.Until(s.retryAt); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-s.stopCtx.Done():
			t.Stop()
			return false
		}
	}

	ctx, cancel := context.WithTimeout(s.stopCtx, s.opts.dialTimeout)
	conn, err := s.opts.dial(ctx, s.network, s.target)
	cancel()
	if err != nil {
		s.fail(fmt.Errorf("dialing %s target %q: %w", s.network, s.target, err))
		return false
	}
	s.conn = conn
	// Close cuts a blocked write short once the flush time is up.
	s.unwatch = context.AfterFunc(s.stopCtx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	return true
}

// writeMessage writes msg to the open connection and returns how many of
// its bytes were written. A receiver that reads slowly keeps the connection:
// only stallTimeout without any progress fails it.
func (s *networkSink) writeMessage(msg []byte) (int, error) {
	total := 0
	for total < len(msg) {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.opts.stallTimeout))
		// Checked after setting the deadline: if Close's watch fires later,
		// its past deadline overrides this one.
		if err := s.stopCtx.Err(); err != nil {
			return total, err
		}
		n, err := s.conn.Write(msg[total:])
		total += n
		if err != nil {
			if n > 0 && isTimeout(err) && s.stopCtx.Err() == nil {
				continue
			}
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// fail drops the connection and schedules the next dial after the backoff.
func (s *networkSink) fail(err error) {
	s.closeConn()
	if s.stopCtx.Err() != nil {
		return
	}

	// Jitter keeps many agents from reconnecting in lockstep after a
	// receiver restart.
	s.retryAt = time.Now().Add(s.backoff/2 + rand.N(s.backoff/2+1))
	s.backoff = min(2*s.backoff, s.opts.backoffMax)

	fields := log.Fields{"target": s.target}
	if s.failing {
		log.WithError(err).WithFields(fields).Debugf("%s alert target still unreachable", s.label)
		return
	}
	s.failing = true
	log.WithError(err).WithFields(fields).Warnf(
		"Cannot deliver alerts to the %s target; queueing them and retrying with backoff", s.label)
}

func (s *networkSink) delivered() {
	s.backoff = s.opts.backoffMin
	s.retryAt = time.Time{}
	if s.failing {
		s.failing = false
		log.WithFields(log.Fields{
			"target":         s.target,
			"alerts_dropped": s.dropped.Load(),
		}).Infof("Alert delivery to the %s target resumed", s.label)
	}
}

func (s *networkSink) closeConn() {
	if s.conn == nil {
		return
	}
	if s.unwatch != nil {
		s.unwatch()
		s.unwatch = nil
	}
	_ = s.conn.Close()
	s.conn = nil
}

// peerClosed reports whether the receiver has closed or reset an open TCP
// connection. A write doesn't tell: the kernel still accepts the first one
// after the receiver hung up, and the alert is lost without an error. It
// never waits, and throws away what the receiver sent, because the end of the
// connection only shows once everything before it has been read.
func peerClosed(conn net.Conn) bool {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	closed := false
	buf := make([]byte, 512)
	_ = raw.Read(func(fd uintptr) bool {
		// Bounded, so a receiver that never stops sending can't hold up alerts.
		for range 128 {
			n, err := syscall.Read(int(fd), buf)
			if n > 0 || errors.Is(err, syscall.EINTR) {
				continue
			}
			closed = !errors.Is(err, syscall.EAGAIN)
			break
		}
		return true // don't wait for more
	})
	return closed
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
