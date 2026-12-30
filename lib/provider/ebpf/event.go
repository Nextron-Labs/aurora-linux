package ebpf

import (
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

const (
	ProviderName = "LinuxEBPF"

	// Event IDs aligned with Sysmon for familiarity.
	EventIDProcessCreation   uint16 = 1
	EventIDNetworkConnection uint16 = 3
	EventIDFileEvent         uint16 = 11
	EventIDBpfEvent          uint16 = 100
)

// ebpfEvent is the concrete Event implementation for events from the eBPF provider.
type ebpfEvent struct {
	id     provider.EventIdentifier
	pid    uint32
	source string
	ts     time.Time
	fields enrichment.DataFieldsMap

	// For alerts only, see AlertFields.
	auditRule string      // the file or exec watch that set an auditd-shaped record's key
	proc      *processRef // the process behind an event other than an exec, nil if unknown
	newNode   *newNode    // what a mknod record's call creates, nil on other records
}

// ID returns the event identifier.
func (e *ebpfEvent) ID() provider.EventIdentifier {
	return e.id
}

// Process returns the PID of the process that generated the event.
func (e *ebpfEvent) Process() uint32 {
	return e.pid
}

// Source returns the provider source string (e.g., "LinuxEBPF:ProcessExec").
func (e *ebpfEvent) Source() string {
	return e.source
}

// Time returns the event timestamp.
func (e *ebpfEvent) Time() time.Time {
	return e.ts
}

// Value returns a field value by name.
func (e *ebpfEvent) Value(fieldname string) enrichment.DataValue {
	return e.fields.Value(fieldname)
}

// ForEach iterates over all fields.
func (e *ebpfEvent) ForEach(fn func(key string, value string)) {
	e.fields.ForEach(fn)
}

// Fields returns the underlying DataFieldsMap for direct manipulation by enrichers.
func (e *ebpfEvent) Fields() enrichment.DataFieldsMap {
	return e.fields
}

// KeywordValues returns the values Sigma keyword lists search (the
// sigma.KeywordProvider interface). Keyword rules are written for log lines,
// so an event offers the text a log line would hold, not every field:
//   - process creation: the command line. Not the parent's: the parent's own
//     event offers it, and every child would repeat the parent's match.
//     One value, so the parts of a condition must match the same text.
//   - file creation: the target file name.
//   - network and BPF events: nothing.
//   - auditd-style records: the record's own fields. EXECVE and PATH records
//     also carry the SYSCALL record's fields for context (uid, pid, exe, ...),
//     which auditd writes on the SYSCALL record only; an integer keyword such
//     as the 0 of "init 0" would otherwise match uid=0.
func (e *ebpfEvent) KeywordValues() []string {
	switch e.id.EventID {
	case EventIDProcessCreation:
		return nonEmpty(e.fields.Value("CommandLine").String)
	case EventIDFileEvent:
		return nonEmpty(e.fields.Value("TargetFilename").String)
	case EventIDAuditRecord:
		typ := e.fields.Value("type").String
		own := typ != "EXECVE" && typ != "PATH"
		var out []string
		e.fields.ForEach(func(k, v string) {
			if own || !syscallContextFields[k] {
				out = append(out, v)
			}
		})
		return out
	}
	return nil
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// Services returns the Sigma logsource services this event belongs to: the
// auditd-compatible records feed the linux/auditd rules.
func (e *ebpfEvent) Services() []string {
	if e.source == SourceAudit {
		return []string{"auditd"}
	}
	return nil
}
