package agent

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	"github.com/NextronSystems/jsonlog/thorlog/parser"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
	log "github.com/sirupsen/logrus"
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

// With --json, --logfile and --tcp-target every output formats an alert on its
// own; all three must carry the same meta.event_id for it.
func TestEveryOutputWritesTheSameEventID(t *testing.T) {
	std := log.StandardLogger()
	origOut, origFormatter, origLevel := std.Out, std.Formatter, std.Level
	t.Cleanup(func() {
		std.SetOutput(origOut)
		std.SetFormatter(origFormatter)
		std.SetLevel(origLevel)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			received <- ""
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		line, _ := bufio.NewReader(conn).ReadString('\n')
		received <- line
	}()

	logPath := filepath.Join(t.TempDir(), "aurora.log")
	params := DefaultParameters()
	params.JSONOutput = true
	params.LogFile = logPath
	params.LogFileFormat = "json"
	params.TCPTarget = ln.Addr().String()
	params.TCPFormat = "json"

	a := New(params)
	matchLogger, err := a.configureLogging()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.closeOutputs)
	var stdout bytes.Buffer
	matchLogger.SetOutput(&stdout)

	matchLogger.WithField(thorv3.PayloadField, &thorv3.Payload{
		Module: "Sigma", Message: "Sigma match: t", EventID: 1,
		Fields: map[string]string{"Image": "/usr/bin/base64"}, Score: 75,
	}).Warn("Sigma match")

	var tcpLine string
	select {
	case tcpLine = <-received:
	case <-time.After(10 * time.Second):
		t.Fatal("no alert reached the TCP target")
	}
	fileLine, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for name, line := range map[string]string{"stdout": stdout.String(), "log file": string(fileLine), "tcp": tcpLine} {
		ev, err := parser.ParseEvent([]byte(strings.TrimSpace(line)))
		if err != nil {
			t.Fatalf("%s: not a THOR event: %v\n%s", name, err, line)
		}
		as, ok := ev.(*thorlog.Assessment)
		if !ok {
			t.Fatalf("%s: %T, want an assessment", name, ev)
		}
		ids[name] = as.Meta.GenID
	}
	if ids["stdout"] == "" || ids["stdout"] != ids["log file"] || ids["stdout"] != ids["tcp"] {
		t.Fatalf("one alert, three event IDs: %v", ids)
	}
}
