package agent

import (
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// logFileWarnInterval rate-limits the "cannot write" warning of the log file.
const logFileWarnInterval = time.Minute

// alertFile is what logFileSink needs of the open log file; tests replace it
// to make writes fail.
type alertFile interface {
	io.WriteCloser
	Stat() (os.FileInfo, error)
}

// logFileSink appends alerts to the --logfile. An alert that can't be
// written, for example because the disk is full, is dropped and counted
// (Dropped); the next one is tried again.
type logFileSink struct {
	path         string
	warnInterval time.Duration

	mu     sync.Mutex
	file   alertFile
	closed bool
	// torn: the file ends in the first part of an alert. The next alert has
	// to start on a new line, or neither of the two could be parsed.
	torn     bool
	warned   bool // warned that writing fails, and not yet that it works again
	lastWarn time.Time

	dropped atomic.Uint64
}

var _ io.Writer = (*logFileSink)(nil)

// openLogFileSink opens path for appending, see openSecureLogFile.
func openLogFileSink(path string) (*logFileSink, error) {
	f, err := openSecureLogFile(path)
	if err != nil {
		return nil, err
	}
	return &logFileSink{
		path:         path,
		warnInterval: logFileWarnInterval,
		file:         f,
		torn:         endsInPartialLine(f),
	}, nil
}

// endsInPartialLine reports whether the last line of f lacks its line break:
// an earlier run stopped while the disk was full.
func endsInPartialLine(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return false
	}
	var last [1]byte
	_, err = f.ReadAt(last[:], st.Size()-1)
	return err == nil && last[0] != '\n'
}

// Write appends one formatted alert. It never fails: an error would make
// logrus skip the hooks after this one, so a full disk would also silence
// the TCP and UDP targets.
func (s *logFileSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	err := s.append(p)
	warn, resumed := false, false
	switch {
	case err != nil:
		s.dropped.Add(1)
		now := time.Now()
		// After Close only a straggler gets here: count it without a warning.
		if !s.closed && (s.lastWarn.IsZero() || now.Sub(s.lastWarn) >= s.warnInterval) {
			s.lastWarn, s.warned, warn = now, true, true
		}
	case s.warned:
		s.warned, resumed = false, true
	}
	s.mu.Unlock()

	// On the status logger, never on the match logger, whose hook this is.
	switch fields := (log.Fields{"logfile": s.path, "alerts_dropped": s.dropped.Load()}); {
	case warn:
		log.WithError(err).WithFields(fields).Warn("Cannot write alerts to the log file; trying again with every alert")
	case resumed:
		log.WithFields(fields).Info("Writing alerts to the log file works again")
	}
	return len(p), nil
}

// append writes p, on a new line if the file ends in a partial alert. That
// part stays in the file: programs that follow a log take a file that shrinks
// for one that was emptied, and read all of it again.
func (s *logFileSink) append(p []byte) error {
	line := p
	if s.torn && !s.empty() {
		line = append([]byte{'\n'}, p...)
	}
	n, err := s.file.Write(line)
	if err != nil {
		s.torn = s.torn || n > 0
		return err
	}
	s.torn = false
	return nil
}

// empty reports whether log rotation has emptied the file.
func (s *logFileSink) empty() bool {
	st, err := s.file.Stat()
	return err == nil && st.Size() == 0
}

// Dropped returns how many alerts could not be written in full.
func (s *logFileSink) Dropped() uint64 {
	return s.dropped.Load()
}

// Close closes the file. It is safe to call more than once.
func (s *logFileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.file.Close()
}
