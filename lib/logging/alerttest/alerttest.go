// Package alerttest checks alerts in tests against docs/alert-schema.json,
// the published layout of Aurora's JSON output.
package alerttest

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
)

// Version is the agent_version of alerts written by NewLogger's logger.
const Version = "1.2.3"

// NewLogger returns a logger that writes alerts as Aurora's JSON output does,
// and the buffer it writes to.
func NewLogger() (*log.Logger, *bytes.Buffer) {
	var out bytes.Buffer
	logger := log.New()
	logger.SetOutput(&out)
	logger.SetFormatter(&logging.JSONFormatter{})
	logger.AddHook(logging.NewAlertContext(Version))
	return logger, &out
}

// Decode parses JSON lines and fails the test if one does not match the
// schema.
func Decode(t testing.TB, lines string) []map[string]any {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	schema, err := c.Compile(filepath.Join(filepath.Dir(self), "..", "..", "..", "docs", "alert-schema.json"))
	if err != nil {
		t.Fatalf("alert schema: %v", err)
	}
	var alerts []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		if line == "" {
			continue
		}
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(line))
		if err != nil {
			t.Fatalf("alert is not JSON: %v\n%s", err, line)
		}
		if err := schema.Validate(doc); err != nil {
			t.Fatalf("alert does not match docs/alert-schema.json: %v\n%s", err, line)
		}
		var alert map[string]any
		if err := json.Unmarshal([]byte(line), &alert); err != nil {
			t.Fatal(err)
		}
		alerts = append(alerts, alert)
	}
	return alerts
}
