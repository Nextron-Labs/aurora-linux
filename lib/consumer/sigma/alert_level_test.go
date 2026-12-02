package sigma

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	log "github.com/sirupsen/logrus"
)

// TestAlertLevelIsSigmaLevel runs real rules through the consumer and the
// production JSON formatter: level is the rule's level, log_level the log
// severity.
func TestAlertLevelIsSigmaLevel(t *testing.T) {
	dir := t.TempDir()
	ids := map[string]string{
		"low": "00000000-0000-4000-8000-000000000001", "medium": "00000000-0000-4000-8000-000000000002",
		"high": "00000000-0000-4000-8000-000000000003", "critical": "00000000-0000-4000-8000-000000000004",
	}
	want := map[string]string{"low": "info", "medium": "warning", "high": "error", "critical": "error"}
	for lvl, id := range ids {
		writeRuleFile(t, dir, lvl+".yml", "title: Level "+lvl+"\nid: "+id+"\nlevel: "+lvl+
			"\nlogsource:\n  product: linux\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: 'lvl-"+lvl+"'\n  condition: selection\n")
	}
	out := &bytes.Buffer{}
	logger := log.New()
	logger.SetOutput(out)
	logger.SetFormatter(&logging.JSONFormatter{})
	c := New(Config{Logger: logger, MinLevel: "info"})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	for lvl := range ids {
		if err := c.HandleEvent(caseTestEvent(map[string]string{"CommandLine": "x lvl-" + lvl})); err != nil {
			t.Fatal(err)
		}
	}
	seen := 0
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil || m["message"] != "Sigma match" {
			continue
		}
		seen++
		lvl, _ := m["rule_level"].(string)
		if m["level"] != lvl || m["log_level"] != want[lvl] {
			t.Errorf("rule_level %q: level=%v log_level=%v, want %q/%q", lvl, m["level"], m["log_level"], lvl, want[lvl])
		}
	}
	if seen != len(ids) {
		t.Fatalf("got %d alerts, want %d:\n%s", seen, len(ids), out)
	}
}
