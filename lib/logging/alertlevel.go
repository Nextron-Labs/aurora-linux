package logging

import (
	"strings"

	log "github.com/sirupsen/logrus"
)

// Keys every formatter writes itself. Alert producers add event fields with
// AddEventField, which moves an event field with one of these names, or one of
// AlertContext's, out of the way (a syslog line's message becomes
// event_message).
const (
	TimestampKey = "timestamp"
	LevelKey     = "level"
	MessageKey   = "message"
)

// AlertLevel is an alert's severity on the Sigma scale. Stored under LevelKey
// in a log entry's fields, it is the level the formatters write (the word in
// JSON and text output, the severity in syslog output) instead of the logrus
// level. Aurora's own status lines carry none and keep info, warning, error.
type AlertLevel string

const (
	LevelInformational AlertLevel = "informational"
	LevelLow           AlertLevel = "low"
	LevelMedium        AlertLevel = "medium"
	LevelHigh          AlertLevel = "high"
	LevelCritical      AlertLevel = "critical"
)

// ParseAlertLevel maps a Sigma level ("info" is accepted for informational)
// to an AlertLevel.
func ParseAlertLevel(s string) (AlertLevel, bool) {
	switch l := AlertLevel(strings.ToLower(strings.TrimSpace(s))); l {
	case "info":
		return LevelInformational, true
	case LevelInformational, LevelLow, LevelMedium, LevelHigh, LevelCritical:
		return l, true
	}
	return "", false
}

// LogLevel is the logrus level an alert of this level is logged at. It only
// decides whether a logger lets the entry through (all three are enabled at
// Aurora's default level); the formatters print the AlertLevel.
func (l AlertLevel) LogLevel() log.Level {
	switch l {
	case LevelInformational, LevelLow:
		return log.InfoLevel
	case LevelHigh, LevelCritical:
		return log.ErrorLevel
	}
	return log.WarnLevel
}

// syslogSeverity is the RFC 5424 severity for an alert level: one value per
// level, so a collector can tell high from critical and low from
// informational.
func (l AlertLevel) syslogSeverity() int {
	switch l {
	case LevelCritical:
		return 2 // crit
	case LevelHigh:
		return 3 // err
	case LevelLow:
		return 5 // notice
	case LevelInformational:
		return 6 // info
	}
	return 4 // warning (medium)
}

// alertLevel returns the AlertLevel an entry carries, if any.
func alertLevel(entry *log.Entry) (AlertLevel, bool) {
	l, ok := entry.Data[LevelKey].(AlertLevel)
	return l, ok && l != ""
}

// levelName is the level word written for an entry.
func levelName(entry *log.Entry) string {
	if l, ok := alertLevel(entry); ok {
		return string(l)
	}
	return entry.Level.String()
}

// reservedKeys are written into an alert after its event fields.
var reservedKeys = map[string]bool{
	TimestampKey: true, LevelKey: true, MessageKey: true,
	AlertTypeKey: true, AlertIDKey: true,
	AgentRunIDKey: true, AgentHostnameKey: true, AgentVersionKey: true,
}

// AddEventField adds an event's field to an alert's fields. A name the alert
// already uses, or a reserved one, gets an "event_" prefix; if that is taken
// too, the field is dropped.
func AddEventField(fields log.Fields, key string, value interface{}) {
	if _, taken := fields[key]; taken || reservedKeys[key] {
		key = "event_" + key
		if _, taken := fields[key]; taken {
			return
		}
	}
	fields[key] = value
}
