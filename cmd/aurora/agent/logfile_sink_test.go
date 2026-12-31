package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// fullFile is a log file on a disk with little space left: like the kernel,
// it writes what still fits and then fails with ENOSPC.
type fullFile struct {
	*os.File
	full bool
	room int
}

func (f *fullFile) Write(p []byte) (int, error) {
	if !f.full || len(p) <= f.room {
		return f.File.Write(p)
	}
	n, err := f.File.Write(p[:f.room])
	f.room -= n
	if err != nil {
		return n, err
	}
	return n, syscall.ENOSPC
}

// newFullFileSink opens a log file sink whose disk the test can fill.
func newFullFileSink(t *testing.T, path string) (*logFileSink, *fullFile) {
	t.Helper()
	s, err := openLogFileSink(path)
	if err != nil {
		t.Fatalf("openLogFileSink() error = %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, fillable(t, s)
}

func fillable(t *testing.T, s *logFileSink) *fullFile {
	t.Helper()
	f, ok := s.file.(*os.File)
	if !ok {
		t.Fatalf("log file is a %T", s.file)
	}
	ff := &fullFile{File: f}
	s.file = ff
	return ff
}

// captureStatusLog redirects the status logger into a buffer.
func captureStatusLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	std := log.StandardLogger()
	origOut, origFormatter, origLevel := std.Out, std.Formatter, std.Level
	t.Cleanup(func() {
		std.SetOutput(origOut)
		std.SetFormatter(origFormatter)
		std.SetLevel(origLevel)
	})
	var buf bytes.Buffer
	std.SetOutput(&buf)
	std.SetFormatter(&log.TextFormatter{DisableTimestamp: true})
	std.SetLevel(log.InfoLevel)
	return &buf
}

func writeAlerts(t *testing.T, s *logFileSink, from, to int) {
	t.Helper()
	for i := from; i < to; i++ {
		line := alertLine(i)
		if n, err := s.Write([]byte(line)); n != len(line) || err != nil {
			t.Fatalf("Write() = %d, %v, want %d and no error", n, err, len(line))
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The part of an alert that still fitted on a full disk must not damage the
// alert after it.
func TestLogFileSinkStartsNewLineAfterPartialAlert(t *testing.T) {
	status := captureStatusLog(t)
	path := filepath.Join(t.TempDir(), "aurora.log")
	s, f := newFullFileSink(t, path)

	writeAlerts(t, s, 0, 2)
	f.full, f.room = true, 5
	writeAlerts(t, s, 2, 6)
	f.full = false
	writeAlerts(t, s, 6, 8)

	want := "alert 000\nalert 001\n" + "alert\n" + "alert 006\nalert 007\n"
	if got := readFile(t, path); got != want {
		t.Fatalf("log file = %q, want %q", got, want)
	}
	if d := s.Dropped(); d != 4 {
		t.Fatalf("Dropped() = %d, want 4", d)
	}
	for msg, n := range map[string]int{"Cannot write alerts to the log file": 1, "works again": 1} {
		if got := strings.Count(status.String(), msg); got != n {
			t.Errorf("status log has %q %d times, want %d:\n%s", msg, got, n, status)
		}
	}
	if !strings.Contains(status.String(), "no space left on device") {
		t.Errorf("the warning lacks the cause:\n%s", status)
	}
}

// A disk that keeps filling up must not fill the status log as well.
func TestLogFileSinkRateLimitsWarnings(t *testing.T) {
	status := captureStatusLog(t)
	s, f := newFullFileSink(t, filepath.Join(t.TempDir(), "aurora.log"))
	for i := 0; i < 20; i++ {
		f.full = i%2 == 0
		writeAlerts(t, s, i, i+1)
	}
	if got := strings.Count(status.String(), "\n"); got != 2 {
		t.Fatalf("status log has %d lines, want one warning and one all-clear:\n%s", got, status)
	}
	s.warnInterval = 0
	f.full = true
	writeAlerts(t, s, 20, 21)
	if got := strings.Count(status.String(), "alerts_dropped=11"); got != 1 {
		t.Fatalf("no new warning after the interval:\n%s", status)
	}
}

// Aurora stopped while the disk was full: the next run must not continue the
// partial line either.
func TestLogFileSinkStartsNewLineAfterRestart(t *testing.T) {
	for name, tc := range map[string]struct{ before, want string }{
		"partial line": {"alert 000\naler", "alert 000\naler\nalert 001\nalert 002\n"},
		"whole line":   {"alert 000\n", "alert 000\nalert 001\nalert 002\n"},
		"empty file":   {"", "alert 001\nalert 002\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "aurora.log")
			if err := os.WriteFile(path, []byte(tc.before), 0o600); err != nil {
				t.Fatal(err)
			}
			s, _ := newFullFileSink(t, path)
			writeAlerts(t, s, 1, 3)
			if got := readFile(t, path); got != tc.want {
				t.Fatalf("log file = %q, want %q", got, tc.want)
			}
		})
	}
}

// Log rotation (copytruncate) also removes the partial line; the emptied file
// must not start with a blank one.
func TestLogFileSinkNoBlankLineAfterRotation(t *testing.T) {
	captureStatusLog(t)
	path := filepath.Join(t.TempDir(), "aurora.log")
	s, f := newFullFileSink(t, path)
	f.full, f.room = true, 5
	writeAlerts(t, s, 0, 1)
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	f.full = false
	writeAlerts(t, s, 1, 2)
	if got, want := readFile(t, path), alertLine(1); got != want {
		t.Fatalf("log file = %q, want %q", got, want)
	}
}

func TestLogFileSinkCountsStragglersAfterClose(t *testing.T) {
	status := captureStatusLog(t)
	s, _ := newFullFileSink(t, filepath.Join(t.TempDir(), "aurora.log"))
	for i := 0; i < 2; i++ {
		if err := s.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}
	writeAlerts(t, s, 0, 1)
	if d := s.Dropped(); d != 1 {
		t.Fatalf("Dropped() = %d, want 1", d)
	}
	if status.Len() != 0 {
		t.Fatalf("a straggler after shutdown was reported:\n%s", status)
	}
}

// A full disk must not keep alerts from the TCP target, and the statistics
// must say how many the file lacks.
func TestFullDiskDoesNotStopOtherOutputs(t *testing.T) {
	status := captureStatusLog(t)
	r := startTCPReceiver(t)
	params := DefaultParameters()
	params.JSONOutput = true
	params.NoStdout = true
	params.LogFile = filepath.Join(t.TempDir(), "aurora.log")
	params.TCPTarget = r.ln.Addr().String()
	a := New(params)
	matchLogger, err := a.configureLogging()
	if err != nil {
		t.Fatalf("configureLogging() error = %v", err)
	}
	t.Cleanup(a.closeOutputs)
	log.SetOutput(status) // configureLogging set it to stderr
	f := fillable(t, a.logFile)

	const n = 9
	for i := 0; i < n; i++ {
		f.full, f.room = i >= 3 && i < 6, 20
		matchLogger.WithField("i", i).Warn("Sigma match")
	}

	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(r.received(), "\n") < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := strings.Count(r.received(), "Sigma match"); got != n {
		t.Fatalf("the TCP target got %d alerts, want %d", got, n)
	}
	var whole []float64
	for _, line := range strings.Split(readFile(t, params.LogFile), "\n") {
		var alert struct{ I float64 }
		if json.Unmarshal([]byte(line), &alert) == nil {
			whole = append(whole, alert.I)
		}
	}
	if want := []float64{0, 1, 2, 6, 7, 8}; !slices.Equal(whole, want) {
		t.Fatalf("whole alerts in the log file: %v, want %v", whole, want)
	}

	a.shutdown()
	for _, field := range []string{`"logfile_alerts_dropped":3`, `"tcp_alerts_dropped":0`} {
		if _, final, _ := strings.Cut(status.String(), "Shutting down"); !strings.Contains(final, field) {
			t.Errorf("final statistics lack %s:\n%s", field, final)
		}
	}
}
