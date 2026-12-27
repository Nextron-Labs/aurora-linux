package logging

import (
	"fmt"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// SyslogFormatter formats log entries as RFC5424-like syslog lines.
type SyslogFormatter struct {
	TimestampFormat string
	Hostname        string
	AppName         string
	Facility        int // 1 to 23; anything else means 1 (user)
}

// Format renders a log entry as a single syslog line.
func (f *SyslogFormatter) Format(entry *log.Entry) ([]byte, error) {
	tsFormat := f.TimestampFormat
	if tsFormat == "" {
		tsFormat = time.RFC3339
	}

	hostname := strings.TrimSpace(f.Hostname)
	if hostname == "" {
		hostname = localHostname()
	}

	appName := strings.TrimSpace(f.AppName)
	if appName == "" {
		appName = "aurora"
	}

	facility := f.Facility
	// 0 is the kernel's facility, which programs may not use (RFC 5424,
	// section 6.2.1), and the value when none is set.
	if facility < 1 || facility > 23 {
		facility = 1 // user-level messages
	}
	severity := severityForLevel(entry.Level)
	if l, ok := alertLevel(entry); ok {
		severity = l.syslogSeverity()
	}
	priority := facility*8 + severity

	var b strings.Builder
	fmt.Fprintf(&b, "<%d>1 %s %s %s - - -", priority, entry.Time.Format(tsFormat), hostname, appName)

	if entry.Message != "" {
		b.WriteString(" ")
		b.WriteString(sanitizeMessage(entry.Message))
	}

	keys := make([]string, 0, len(entry.Data))
	for k := range entry.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(" ")
		b.WriteString(formatTextFieldKey(k))
		b.WriteString("=")
		b.WriteString(formatTextFieldValue(entry.Data[k]))
	}
	b.WriteString("\n")

	return []byte(b.String()), nil
}

func severityForLevel(level log.Level) int {
	switch level {
	case log.PanicLevel, log.FatalLevel:
		return 2
	case log.ErrorLevel:
		return 3
	case log.WarnLevel:
		return 4
	case log.InfoLevel:
		return 6
	case log.DebugLevel, log.TraceLevel:
		return 7
	default:
		return 6
	}
}
