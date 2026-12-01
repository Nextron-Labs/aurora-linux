package logging

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

func alertEntry(level AlertLevel) *log.Entry {
	return &log.Entry{
		Time:    time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC),
		Level:   level.LogLevel(),
		Message: "Sigma match",
		Data:    log.Fields{LevelKey: level, "sigma_rule": "r1"},
	}
}

func TestParseAlertLevel(t *testing.T) {
	tests := []struct {
		in   string
		want AlertLevel
		ok   bool
	}{
		{"informational", LevelInformational, true},
		{"info", LevelInformational, true},
		{" Low ", LevelLow, true},
		{"MEDIUM", LevelMedium, true},
		{"high", LevelHigh, true},
		{"critical", LevelCritical, true},
		{"warning", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := ParseAlertLevel(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("ParseAlertLevel(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAlertLevelInEveryFormat(t *testing.T) {
	tests := []struct {
		level    AlertLevel
		severity int
		logLevel log.Level
	}{
		{LevelInformational, 6, log.InfoLevel},
		{LevelLow, 5, log.InfoLevel},
		{LevelMedium, 4, log.WarnLevel},
		{LevelHigh, 3, log.ErrorLevel},
		{LevelCritical, 2, log.ErrorLevel},
	}
	for _, tc := range tests {
		t.Run(string(tc.level), func(t *testing.T) {
			if got := tc.level.LogLevel(); got != tc.logLevel {
				t.Fatalf("LogLevel() = %v, want %v", got, tc.logLevel)
			}

			out, err := (&JSONFormatter{}).Format(alertEntry(tc.level))
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]interface{}
			if err := json.Unmarshal(out, &m); err != nil {
				t.Fatal(err)
			}
			if got := m["level"]; got != string(tc.level) {
				t.Fatalf("JSON level = %v, want %s", got, tc.level)
			}

			out, err = (&TextFormatter{}).Format(alertEntry(tc.level))
			if err != nil {
				t.Fatal(err)
			}
			text := string(out)
			if want := "2026-03-14T12:00:00Z " + strings.ToUpper(string(tc.level)) + " Sigma match "; !strings.HasPrefix(text, want) {
				t.Fatalf("text = %q, want prefix %q", text, want)
			}
			if strings.Contains(text, "level=") {
				t.Fatalf("text repeats the level as a field: %q", text)
			}

			out, err = (&SyslogFormatter{Hostname: "h", Facility: 1}).Format(alertEntry(tc.level))
			if err != nil {
				t.Fatal(err)
			}
			pri := "<" + strconv.Itoa(8+tc.severity) + ">1 "
			if !strings.HasPrefix(string(out), pri) {
				t.Fatalf("syslog = %q, want priority %s", out, pri)
			}
		})
	}
}

func TestStatusLinesKeepLogrusLevel(t *testing.T) {
	entry := &log.Entry{Time: time.Now(), Level: log.WarnLevel, Message: "x"}
	out, err := (&JSONFormatter{}).Format(entry)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"level":"warning"`) {
		t.Fatalf("status line level changed: %s", out)
	}
	out, _ = (&SyslogFormatter{Hostname: "h", Facility: 1}).Format(entry)
	if !strings.HasPrefix(string(out), "<12>1 ") {
		t.Fatalf("status line severity changed: %s", out)
	}
}

func TestAddEventField(t *testing.T) {
	fields := log.Fields{"sigma_rule": "r1", LevelKey: LevelHigh}
	AddEventField(fields, "Image", "/bin/sh")
	AddEventField(fields, "sigma_rule", "forged")
	AddEventField(fields, "message", "sshd line")
	AddEventField(fields, "timestamp", "event ts")
	AddEventField(fields, "level", "event level")
	AddEventField(fields, "sigma_rule", "dropped: event_sigma_rule is taken")

	want := log.Fields{
		"sigma_rule":       "r1",
		LevelKey:           LevelHigh,
		"Image":            "/bin/sh",
		"event_sigma_rule": "forged",
		"event_message":    "sshd line",
		"event_timestamp":  "event ts",
		"event_level":      "event level",
	}
	if len(fields) != len(want) {
		t.Fatalf("fields = %v, want %v", fields, want)
	}
	for k, v := range want {
		if fields[k] != v {
			t.Fatalf("fields[%q] = %v, want %v", k, fields[k], v)
		}
	}
}
