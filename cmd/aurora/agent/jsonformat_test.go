package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	"github.com/NextronSystems/jsonlog/thorlog/parser"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
)

func TestValidateJSONFormat(t *testing.T) {
	for _, ok := range []string{"", "aurora", "thor-v3", " THOR-V3 "} {
		if err := validateJSONFormat(ok); err != nil {
			t.Errorf("validateJSONFormat(%q) = %v", ok, err)
		}
	}
	err := validateJSONFormat("thor-v2")
	if err == nil || !strings.Contains(err.Error(), "--json-format") {
		t.Fatalf("validateJSONFormat(thor-v2) = %v, want an error naming the flag", err)
	}
}

func TestJSONFormatterSelection(t *testing.T) {
	// THOR v3 is the default, also when the format is empty.
	if got := DefaultParameters().JSONFormat; got != "thor-v3" {
		t.Fatalf("default JSONFormat = %q, want thor-v3", got)
	}
	empty := DefaultParameters()
	empty.JSONFormat = ""
	if _, ok := New(empty).jsonFormatter().(*thorv3.Formatter); !ok {
		t.Fatal("an empty JSON format must mean thor-v3")
	}

	legacy := DefaultParameters()
	legacy.JSONFormat = "aurora"
	if _, ok := New(legacy).jsonFormatter().(*logging.JSONFormatter); !ok {
		t.Fatalf("aurora format = %T, want the Aurora formatter", New(legacy).jsonFormatter())
	}

	a := New(DefaultParameters())
	f, ok := a.jsonFormatter().(*thorv3.Formatter)
	if !ok {
		t.Fatalf("default format = %T", a.jsonFormatter())
	}
	// One formatter for every output: all of them share the scan ID.
	if a.jsonFormatter() != f || a.formatterFor(outputFormatJSON) != f {
		t.Fatal("outputs must share one THOR formatter and scan_id")
	}
	if _, ok := a.formatterFor(outputFormatSyslog).(*logging.SyslogFormatter); !ok {
		t.Fatal("syslog outputs keep the syslog format")
	}
}

func TestThorV3LogFileOutput(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "aurora.log")
	params := DefaultParameters() // thor-v3 is the default
	params.LogFile = logPath
	params.LogFileFormat = "json"
	params.NoStdout = true

	a := New(params)
	matchLogger, err := a.configureLogging()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.closeOutputs)

	matchLogger.WithField(thorv3.PayloadField, &thorv3.Payload{
		Module: "Sigma", Message: "Sigma match: t", EventID: 200,
		Fields: map[string]string{"type": "PATH", "name": "/etc/x"}, Score: 75,
		Reasons: []thorv3.Reason{{
			Summary:   "Sigma rule t (selection)",
			Signature: thorv3.Signature{Class: thorv3.ClassSigmaRule, Rulename: "t"},
			Matches:   []thorv3.Match{{Field: "name", Value: "/etc/x"}},
		}},
	}).Warn("Sigma match")
	matchLogger.WithField("rule_path", "/r.yml").Info("Sigma rules loaded")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), data)
	}
	ev, err := parser.ParseEvent([]byte(lines[0]))
	if err != nil {
		t.Fatalf("alert is not a valid THOR event: %v\n%s", err, lines[0])
	}
	if a, ok := ev.(*thorlog.Assessment); !ok || a.Meta.Lvl != thorlog.Alert || a.Score != 75 {
		t.Fatalf("alert = %#v", ev)
	}
	ev, err = parser.ParseEvent([]byte(lines[1]))
	if err != nil {
		t.Fatalf("message is not a valid THOR event: %v\n%s", err, lines[1])
	}
	if _, ok := ev.(*thorlog.Message); !ok {
		t.Fatalf("plain entry = %T, want a THOR message", ev)
	}
}
