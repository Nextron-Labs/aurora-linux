package audit

import (
	"strconv"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// mapRecordToEvents converts a grouped audit record into one or more events.
// Each audit record type (SYSCALL, EXECVE, PATH, PROCTITLE, etc.) in the group
// produces one event. SYSCALL fields except "key" are merged into every event
// as context, since the other records don't name the process.
func mapRecordToEvents(record *auditRecord) []*auditEvent {
	// Find SYSCALL line (if any) — its fields are merged into all events.
	var syscallFields map[string]string
	var pid uint32
	for _, line := range record.Lines {
		if line.RecordType == "SYSCALL" {
			syscallFields = line.Fields
			if pidStr, ok := line.Fields["pid"]; ok {
				if n, err := strconv.ParseUint(pidStr, 10, 32); err == nil {
					pid = uint32(n)
				}
			}
			break
		}
	}

	var events []*auditEvent
	for _, line := range record.Lines {
		fields := buildRawFieldsMap(line, syscallFields)

		// If no pid from SYSCALL, try from this line
		evtPid := pid
		if evtPid == 0 {
			if pidStr, ok := line.Fields["pid"]; ok {
				if n, err := strconv.ParseUint(pidStr, 10, 32); err == nil {
					evtPid = uint32(n)
				}
			}
		}

		events = append(events, &auditEvent{
			id: provider.EventIdentifier{
				ProviderName: ProviderName,
				EventID:      EventIDAudit,
			},
			pid:    evtPid,
			source: SourceAuditd,
			ts:     record.Timestamp,
			fields: fields,
		})
	}

	return events
}

// buildRawFieldsMap creates a DataFieldsMap with raw audit fields.
// The "type" field is set to the record type (SYSCALL, EXECVE, PATH, etc.).
// If syscallFields is provided, those fields are merged in (without overwriting
// fields already present on this line). "key" stays on the SYSCALL record, where
// auditd writes it: on every record, a rule that matches on the key alone
// (lnx_auditd_susp_c2_commands) matched one program start six times, and the
// repeats used up the rule's throttle, so the next starts raised no alert.
func buildRawFieldsMap(line *auditLine, syscallFields map[string]string) enrichment.DataFieldsMap {
	// Estimate capacity: line fields + syscall fields + type field
	capacity := len(line.Fields) + 1
	if syscallFields != nil {
		capacity += len(syscallFields)
	}
	fields := make(enrichment.DataFieldsMap, capacity)

	// Set record type
	fields.AddField("type", line.RecordType)

	// Add all fields from the SYSCALL record as context (won't overwrite)
	if syscallFields != nil && line.RecordType != "SYSCALL" {
		for k, v := range syscallFields {
			if k != "key" {
				fields.AddField(k, v)
			}
		}
	}

	// Add this record's own fields (overwrites SYSCALL fields if same key)
	for k, v := range line.Fields {
		fields.AddField(k, v)
	}

	return fields
}
