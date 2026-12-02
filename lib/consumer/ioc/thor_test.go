package ioc

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	"github.com/NextronSystems/jsonlog/thorlog/parser"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
	log "github.com/sirupsen/logrus"
)

type captureHook struct{ entries []*log.Entry }

func (h *captureHook) Levels() []log.Level { return log.AllLevels }
func (h *captureHook) Fire(e *log.Entry) error {
	cp := *e
	h.entries = append(h.entries, &cp)
	return nil
}

// TestIOCMatchesAreValidThorV3Assessments runs real IOC matches through the
// THOR v3 formatter and the THOR library's parser.
func TestIOCMatchesAreValidThorV3Assessments(t *testing.T) {
	dir := t.TempDir()
	filenameIOCs := filepath.Join(dir, "filename-iocs.txt")
	c2IOCs := filepath.Join(dir, "c2-iocs.txt")
	if err := os.WriteFile(filenameIOCs, []byte(`(?i)/evil\.exe;85`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c2IOCs, []byte("203.0.113.5;65\n"), 0600); err != nil {
		t.Fatal(err)
	}

	hook := &captureHook{}
	l := log.New()
	l.SetOutput(io.Discard)
	l.AddHook(hook)
	c := New(Config{FilenameIOCPath: filenameIOCs, FilenameIOCRequired: true, C2IOCPath: c2IOCs, C2IOCRequired: true, Logger: l})
	if err := c.Initialize(); err != nil {
		t.Fatal(err)
	}

	events := []*testEvent{
		{
			id: provider.EventIdentifier{ProviderName: "LinuxEBPF", EventID: 11}, source: "LinuxEBPF:FileCreate",
			ts: time.Unix(1700000001, 0).UTC(),
			fields: enrichment.DataFieldsMap{
				"TargetFilename": enrichment.NewStringValue("/tmp/evil.exe"),
				"Image":          enrichment.NewStringValue("/usr/bin/curl"),
				"ProcessId":      enrichment.NewStringValue("77"),
			},
		},
		{
			id: provider.EventIdentifier{ProviderName: "LinuxEBPF", EventID: 3}, source: "LinuxEBPF:NetConnect",
			ts: time.Unix(1700000002, 0).UTC(),
			fields: enrichment.DataFieldsMap{
				"DestinationIp":   enrichment.NewStringValue("203.0.113.5"),
				"DestinationPort": enrichment.NewStringValue("443"),
				"Image":           enrichment.NewStringValue("/usr/bin/curl"),
			},
		},
	}
	for _, ev := range events {
		if err := c.HandleEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	if len(hook.entries) != 2 {
		t.Fatalf("got %d IOC alerts, want 2", len(hook.entries))
	}

	f := &thorv3.Formatter{Hostname: "h", ScanID: "S-abcdefghijkl"}
	for i, want := range []struct {
		subject, pointer string
		class            thorlog.Sigclass
		score            int64
		level            thorlog.LogLevel
	}{
		{"file", "/path", thorlog.ClassFilenameIOC, 85, thorlog.Alert},
		{"process", "/connections/0/remote_ip", thorlog.ClassC2IOC, 65, thorlog.Warning},
	} {
		line, err := f.Format(hook.entries[i])
		if err != nil {
			t.Fatal(err)
		}
		ev, err := parser.ParseEvent(line)
		if err != nil {
			t.Fatalf("alert %d rejected by the THOR parser: %v\n%s", i, err, line)
		}
		a := ev.(*thorlog.Assessment)
		if a.Meta.Mod != "IOC" || a.Meta.Lvl != want.level || a.Score != want.score {
			t.Errorf("alert %d: meta/score = %+v / %d", i, a.Meta, a.Score)
		}
		if len(a.Reasons) != 1 || a.Reasons[0].Class != want.class {
			t.Fatalf("alert %d: reasons = %+v", i, a.Reasons)
		}
		if got := a.Reasons[0].StringMatches[0].Field.ToJsonPointer().String(); got != want.pointer {
			t.Errorf("alert %d: match points to %q, want %q", i, got, want.pointer)
		}
		if !strings.Contains(string(line), `"type":"`+want.subject+`"`) {
			t.Errorf("alert %d: subject is not a %s: %s", i, want.subject, line)
		}
	}
	if a, _ := hookAssessment(t, f, hook.entries[0]); len(a.Ancestors) != 1 {
		t.Errorf("the creating process must be the file's ancestor, got %+v", a.Ancestors)
	}
}

func hookAssessment(t *testing.T, f *thorv3.Formatter, e *log.Entry) (*thorlog.Assessment, error) {
	t.Helper()
	line, err := f.Format(e)
	if err != nil {
		return nil, err
	}
	ev, err := parser.ParseEvent(line)
	if err != nil {
		return nil, err
	}
	return ev.(*thorlog.Assessment), nil
}

// The IOC consumer's alerts for the THOR format redact like the Sigma
// consumer's: credentials in arguments, headers and URLs must not reach them.
func TestIOCThorAlertHasNoCredentials(t *testing.T) {
	dir := t.TempDir()
	iocs := filepath.Join(dir, "filename-iocs.txt")
	if err := os.WriteFile(iocs, []byte(`(?i)/evil\.sh;85`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hook := &captureHook{}
	l := log.New()
	l.SetOutput(io.Discard)
	l.AddHook(hook)
	c := New(Config{FilenameIOCPath: iocs, FilenameIOCRequired: true, Logger: l})
	if err := c.Initialize(); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"curl -u admin:hunter2 http://x/evil.sh",
		"curl -H 'Authorization: Bearer hunter2' http://x/evil.sh",
		"curl http://user:hunter2@x/evil.sh",
	} {
		hook.entries = nil
		ev := &testEvent{
			id: provider.EventIdentifier{ProviderName: "LinuxEBPF", EventID: 1}, source: "LinuxEBPF:ProcessExec",
			ts: time.Unix(1700000001, 0).UTC(),
			fields: enrichment.DataFieldsMap{
				"Image":       enrichment.NewStringValue("/usr/bin/curl"),
				"CommandLine": enrichment.NewStringValue(cmd),
			},
		}
		if err := c.HandleEvent(ev); err != nil {
			t.Fatal(err)
		}
		if len(hook.entries) == 0 {
			t.Fatalf("%q: no IOC alert", cmd)
		}
		line, err := (&thorv3.Formatter{Hostname: "h", ScanID: "S-abcdefghijkl"}).Format(hook.entries[0])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(line), "hunter2") {
			t.Errorf("%q: credential in the THOR line:\n%s", cmd, line)
		}
	}
}
