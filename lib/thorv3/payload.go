// Package thorv3 renders Aurora alerts and log messages in the THOR JSON log
// format, version 3.0.0 (github.com/NextronSystems/jsonlog), so that Nextron
// products share one output format.
//
// Consumers attach a Payload to a log entry under PayloadField. The Formatter
// turns an entry with a payload into a "THOR assessment" and any other entry
// into a "THOR message".
package thorv3

import (
	"sync"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
)

// PayloadField is the logrus field that carries a *Payload. The other
// formatters of Aurora leave it out.
const PayloadField = logging.ThorPayloadField

// Signature classes (jsonlog's Sigclass values).
const (
	ClassSigmaRule   = "Sigma Rule"
	ClassFilenameIOC = "Filename IOC"
	ClassC2IOC       = "Domain IOC"
	// ClassInternalHeuristic is a detection built into Aurora, such as a
	// tamper alert.
	ClassInternalHeuristic = "Internal Heuristic"
)

// Payload is everything the Formatter needs to build one assessment.
type Payload struct {
	// Module is the meta.module of the event ("Sigma", "IOC").
	Module string
	// Message is the assessment text.
	Message string
	// EventTime is when the event happened (the subject's creation or load
	// time). The zero time means the time the alert was logged.
	EventTime time.Time
	// EventID is Aurora's event ID (1 process, 3 network, 11 file, 100 bpf,
	// 200 auditd-style record, 300 syslog line); it selects the subject type.
	// An alert without an event, such as a tamper alert, leaves it 0: its
	// fields then become an audit log entry, like any other record.
	EventID uint16
	// Fields are the event's fields, already redacted for logging.
	Fields map[string]string
	// Score is the assessment score (0-100).
	Score int
	// Reasons explain the score. At most MaxReasons are rendered.
	Reasons []Reason

	idOnce sync.Once
	id     string
}

// ID returns the alert's meta.event_id. It is created when it is first asked
// for and then kept: every output (stdout, log file, TCP, UDP) formats the
// same log entry, and with it the same payload, so they all write the same ID
// for one alert. A Payload therefore belongs to one alert and must not be
// reused for another.
func (p *Payload) ID() string {
	p.idOnce.Do(func() { p.id = newEventID() })
	return p.id
}

// Reason is one signature that matched, for example one detection item of a
// Sigma rule.
type Reason struct {
	Summary   string
	Signature Signature
	Matches   []Match
}

// Signature describes the rule or indicator behind a Reason.
type Signature struct {
	Score          int
	Class          string
	Refs           []string
	Date           string
	Tags           []string
	Rulename       string
	Description    string
	Author         string
	ID             string
	FalsePositives []string
	// Internal marks a detection built into Aurora. All others come from
	// rules and IOC files the user supplies.
	Internal bool
}

// Match is one event field value that satisfied a signature.
type Match struct {
	// Field is the event field (for example "CommandLine").
	Field string
	// Pattern is what the signature looked for in it, when that is a plain
	// token ("-d", "/base64"); empty or a regular expression otherwise.
	Pattern string
	// Value is the event's value for Field, already redacted for logging.
	Value string
}
