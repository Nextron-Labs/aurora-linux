package thorv3

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

// Formatter writes log entries as single-line THOR v3 JSON events: entries
// with a Payload become "THOR assessment" events, all others "THOR message"
// events.
type Formatter struct {
	// Hostname is meta.hostname.
	Hostname string
	// ScanID is meta.scan_id. Every run of Aurora is one scan.
	ScanID string
}

// NewFormatter returns a Formatter for this host and a fresh scan ID.
func NewFormatter() *Formatter {
	host, _ := os.Hostname()
	return &Formatter{Hostname: host, ScanID: NewScanID()}
}

const scanIDAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// NewScanID returns an ID in THOR's scan ID form, "S-" and 12 characters.
func NewScanID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "S-000000000000"
	}
	for i := range b {
		b[i] = scanIDAlphabet[int(b[i])%len(scanIDAlphabet)]
	}
	return "S-" + string(b)
}

// newEventID returns a random UUID. uuid.NewString panics when the system has
// no randomness; a log line must not take the agent down.
func newEventID() string {
	id, err := uuid.NewRandom()
	if err != nil {
		return uuid.Nil.String()
	}
	return id.String()
}

// Format implements logrus.Formatter.
//
// Every output formats an entry on its own. An alert's meta.event_id comes
// from its payload, so all outputs write the same ID for it; a plain message
// gets a new ID each time it is formatted.
func (f *Formatter) Format(entry *log.Entry) ([]byte, error) {
	meta := thorlog.LogEventMetadata{
		Time:   entry.Time,
		Lvl:    levelForLogrus(entry.Level),
		Mod:    "Aurora",
		ScanID: f.ScanID,
		Source: f.Hostname,
	}

	p, _ := entry.Data[PayloadField].(*Payload)
	if p == nil {
		meta.GenID = newEventID()
	} else {
		meta.GenID = p.ID()
		if p.Module != "" {
			meta.Mod = p.Module
		}
		if line, err := encodeSafely(func() any { return assessment(p, meta) }); err == nil {
			return line, nil
		}
		// The alert could not be rendered as an assessment; log it as a
		// message instead of losing it.
	}
	line, err := encodeSafely(func() any { return message(entry, meta) })
	if err != nil {
		// A field value that cannot be encoded must not cost the whole line.
		return encodeSafely(func() any {
			return message(&log.Entry{Message: entry.Message, Data: log.Fields{"formatting_error": err.Error()}}, meta)
		})
	}
	return line, nil
}

// encodeSafely encodes what build returns, turning a panic in the THOR
// library into an error.
func encodeSafely(build func() any) (line []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("building THOR event: %v", r)
		}
	}()
	return encode(build())
}

func encode(event any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		return nil, fmt.Errorf("encoding THOR event: %w", err)
	}
	return buf.Bytes(), nil
}

func levelForLogrus(l log.Level) thorlog.LogLevel {
	switch l {
	case log.PanicLevel, log.FatalLevel, log.ErrorLevel:
		return thorlog.Error
	case log.WarnLevel:
		return thorlog.Warning
	case log.InfoLevel:
		return thorlog.Info
	default:
		return thorlog.Debug
	}
}

// message renders a plain log entry as a THOR message; the entry's fields
// become the message's fields, sorted by name.
func message(entry *log.Entry, meta thorlog.LogEventMetadata) *thorlog.Message {
	msg := thorlog.NewMessage(meta, entry.Message)
	keys := make([]string, 0, len(entry.Data))
	for k := range entry.Data {
		if k == PayloadField {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := entry.Data[k]
		if err, ok := v.(error); ok {
			v = err.Error()
		} else if _, err := json.Marshal(v); err != nil {
			v = fmt.Sprint(v) // for example a channel, a function or NaN
		}
		msg.Fields = append(msg.Fields, thorlog.MessageField{Key: k, Value: v})
	}
	return msg
}
