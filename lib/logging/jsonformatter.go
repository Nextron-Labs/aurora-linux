package logging

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// sigmaLevels are the severities a Sigma rule can declare. Any other value
// (a typo in a rule) leaves level as the log severity.
var sigmaLevels = map[string]bool{
	"informational": true, "info": true, "low": true,
	"medium": true, "high": true, "critical": true,
}

// JSONFormatter formats log entries as single-line JSON objects, suitable for
// SIEM ingestion.
type JSONFormatter struct {
	TimestampFormat string
}

// Format renders a log entry as a JSON line.
func (f *JSONFormatter) Format(entry *log.Entry) ([]byte, error) {
	data := make(map[string]interface{}, len(entry.Data)+3)

	for k, v := range entry.Data {
		// json.Marshal renders most error types as {}, losing the text.
		if err, ok := v.(error); ok {
			data[k] = err.Error()
			continue
		}
		data[k] = v
	}

	tsFormat := f.TimestampFormat
	if tsFormat == "" {
		tsFormat = time.RFC3339Nano
	}

	data["timestamp"] = entry.Time.Format(tsFormat)
	data["level"] = entry.Level.String()
	// A Sigma alert reports the rule's own severity as "level", so that high
	// and critical stay distinguishable. The log level it was emitted at
	// (info, warning, error) moves to "log_level".
	if _, isSigma := entry.Data["sigma_rule"]; isSigma {
		if rl, ok := entry.Data["rule_level"].(string); ok {
			rl = strings.ToLower(strings.TrimSpace(rl))
			if sigmaLevels[rl] {
				data["log_level"] = entry.Level.String()
				data["level"] = rl
			}
		}
	}
	if entry.Message != "" {
		data["message"] = entry.Message
	}

	serialized, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal fields to JSON: %w", err)
	}
	return append(serialized, '\n'), nil
}
