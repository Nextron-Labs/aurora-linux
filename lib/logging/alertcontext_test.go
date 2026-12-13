package logging

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"testing"

	log "github.com/sirupsen/logrus"
)

// writeHook writes entries like the agent's log file and network outputs.
type writeHook struct{ w io.Writer }

func (h writeHook) Levels() []log.Level { return log.AllLevels }
func (h writeHook) Fire(e *log.Entry) error {
	line, err := (&JSONFormatter{}).Format(e)
	if err == nil {
		_, err = h.w.Write(line)
	}
	return err
}

func decodeLine(t *testing.T, b *bytes.Buffer) map[string]any {
	t.Helper()
	line, err := b.ReadBytes('\n')
	if err != nil {
		t.Fatalf("no line: %v", err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAlertContextIsTheSameInEveryOutput(t *testing.T) {
	var stdout, file bytes.Buffer
	logger := log.New()
	logger.SetOutput(&stdout)
	logger.SetFormatter(&JSONFormatter{})
	ctx := NewAlertContext("v1.2.3")
	logger.AddHook(ctx)
	logger.AddHook(writeHook{&file})

	host, err := os.Hostname()
	if err != nil {
		t.Skip("no host name")
	}
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		fields := log.Fields{LevelKey: LevelHigh, AlertTypeKey: AlertTypeSigma}
		// A syslog line or auditd record may carry fields of these names.
		AddEventField(fields, AlertIDKey, "forged")
		AddEventField(fields, AgentHostnameKey, "other-host")
		AddEventField(fields, AlertTypeKey, "tamper")
		logger.WithFields(fields).Error("Sigma match")

		a, b := decodeLine(t, &stdout), decodeLine(t, &file)
		id, _ := a[AlertIDKey].(string)
		if !uuid.MatchString(id) || seen[id] {
			t.Errorf("alert_id = %q, want a new version 4 UUID", id)
		}
		seen[id] = true
		if b[AlertIDKey] != id {
			t.Errorf("file has alert_id %v, stdout %v", b[AlertIDKey], id)
		}
		want := map[string]any{
			AgentRunIDKey: ctx.RunID, AgentHostnameKey: host, AgentVersionKey: "1.2.3", AlertTypeKey: "sigma",
			"event_alert_id": "forged", "event_agent_hostname": "other-host", "event_alert_type": "tamper",
		}
		for k, v := range want {
			if a[k] != v {
				t.Errorf("%s = %v, want %v", k, a[k], v)
			}
		}
	}
	if other := NewAlertContext("1.2.3"); other.RunID == ctx.RunID || !regexp.MustCompile(`^R-[0-9a-z]{12}$`).MatchString(ctx.RunID) {
		t.Errorf("run IDs %q and %q", ctx.RunID, other.RunID)
	}
}

// Aurora's status lines are not alerts.
func TestAlertContextLeavesStatusLinesAlone(t *testing.T) {
	var out bytes.Buffer
	logger := log.New()
	logger.SetOutput(&out)
	logger.SetFormatter(&JSONFormatter{})
	logger.AddHook(NewAlertContext("1.2.3"))
	logger.Info("started")
	if m := decodeLine(t, &out); len(m) != 3 {
		t.Errorf("status line = %v", m)
	}
}
