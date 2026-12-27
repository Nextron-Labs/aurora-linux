package sigma

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/logging/alerttest"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
)

// alertsFor loads one rule and returns the alerts it raises on an event.
func alertsFor(t *testing.T, rule string, event *testEvent) []map[string]any {
	t.Helper()
	dir := t.TempDir()
	writeRuleFile(t, dir, "rule.yml", rule)
	logger, out := alerttest.NewLogger()
	c := New(Config{Logger: logger, MinLevel: "info"})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := c.HandleEvent(event); err != nil {
		t.Fatal(err)
	}
	return alerttest.Decode(t, out.String())
}

func fieldsOf(kv ...string) enrichment.DataFieldsMap {
	f := enrichment.DataFieldsMap{}
	for i := 0; i < len(kv); i += 2 {
		f.AddField(kv[i], kv[i+1])
	}
	return f
}

func stringsIn(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		out = append(out, x.(string))
	}
	return out
}

// Several detection items test the same field here. Each pattern must be
// reported for its own item only, and the filter, which tests it too but did
// not match, for none.
func TestAlertNamesTheMatchedSelections(t *testing.T) {
	const head = `title: Selections
id: 7d1c4e2a-5b0f-4c8e-9a51-2f3e8d6b1c07
level: high
logsource: {product: linux, category: process_creation}
detection:
`
	event := &testEvent{ts: time.Unix(1700000000, 0).UTC(), fields: fieldsOf(
		"Image", "/usr/bin/curl", "CommandLine", "curl -o /tmp/x https://example.com")}

	cases := []struct {
		name, detection     string
		selections, strings []string
	}{
		{"one item", `
  selection: {CommandLine|contains: ' -o '}
  condition: selection`,
			[]string{"selection"}, []string{"selection: ' -o ' in CommandLine"}},
		{"and, filter", `
  selection_img: {Image|endswith: [/curl, /wget]}
  selection_cli: {CommandLine|contains: [/tmp/, /dev/shm/]}
  filter: {CommandLine|contains|all: [https, localhost]}
  condition: all of selection_* and not filter`,
			[]string{"selection_cli", "selection_img"},
			[]string{"selection_cli: '/tmp/' in CommandLine", "selection_img: '/curl' in Image"}},
		{"one of several on a field", `
  selection_out: {CommandLine|contains: ' -o '}
  selection_url: {CommandLine|contains: 'https://'}
  selection_no: {CommandLine|contains: '--data'}
  condition: 1 of selection_*`,
			[]string{"selection_out", "selection_url"},
			[]string{"selection_out: ' -o ' in CommandLine", "selection_url: 'https://' in CommandLine"}},
		{"keywords have no field", `
  keywords: [example.com]
  selection: {Image|endswith: /curl}
  condition: keywords and selection`,
			[]string{"keywords", "selection"}, []string{"selection: '/curl' in Image"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			alerts := alertsFor(t, head+strings.TrimPrefix(c.detection, "\n")+"\n", event)
			if len(alerts) != 1 {
				t.Fatalf("got %d alerts, want 1", len(alerts))
			}
			if got := stringsIn(alerts[0]["sigma_match_selections"]); !reflect.DeepEqual(got, c.selections) {
				t.Errorf("sigma_match_selections = %q, want %q", got, c.selections)
			}
			if got := stringsIn(alerts[0]["sigma_match_strings"]); !reflect.DeepEqual(got, c.strings) {
				t.Errorf("sigma_match_strings = %q, want %q", got, c.strings)
			}
		})
	}
}

// fielderEvent is an event with fields for alerts only (provider.AlertFielder).
type fielderEvent struct {
	testEvent
	extra map[string]string
}

func (e *fielderEvent) AlertFields() map[string]string { return e.extra }

func TestAlertFieldsAreShownRedactedButNeverMatched(t *testing.T) {
	dir := t.TempDir()
	const rule = `title: %T
id: 00000000-0000-4000-8000-00000000000%N
level: high
logsource: {product: linux, category: process_creation}
detection:
  selection: {%D}
  condition: selection
`
	for n, detection := range map[string]string{"1": "comm: ssh", "2": "CommandLine|contains: ssh"} {
		writeRuleFile(t, dir, n+".yml", strings.NewReplacer("%T", "rule "+n, "%N", n, "%D", detection).Replace(rule))
	}
	logger, out := alerttest.NewLogger()
	c := New(Config{Logger: logger, MinLevel: "info"})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	event := &fielderEvent{
		testEvent: testEvent{ts: time.Unix(1700000000, 0).UTC(), fields: fieldsOf("comm", "ssh", "key", "susp_activity")},
		extra: map[string]string{
			"CommandLine":       "ssh host mysql --password hunter2",
			"ParentCommandLine": "curl -b sid=c00kie https://example.com",
			"key":               "must not replace the event's own field",
		},
	}
	if err := c.HandleEvent(event); err != nil {
		t.Fatal(err)
	}
	alerts := alerttest.Decode(t, out.String())
	if len(alerts) != 1 || alerts[0]["rule_title"] != "rule 1" {
		t.Fatalf("alerts = %v, want one from rule 1 only", alerts)
	}
	for k, want := range map[string]string{
		"CommandLine":       "ssh host mysql --password [REDACTED]",
		"ParentCommandLine": "curl -b [REDACTED] https://example.com",
		"key":               "susp_activity",
	} {
		if alerts[0][k] != want {
			t.Errorf("%s = %q, want %q", k, alerts[0][k], want)
		}
	}
}

// Every JSON example in the docs has the fields of a real alert.
func TestDocumentedAlertsMatchTheSchema(t *testing.T) {
	for file, want := range map[string]int{"configuration.md": 1, "log-format.md": 5} {
		doc, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", file))
		if err != nil {
			t.Fatal(err)
		}
		blocks := strings.Split(string(doc), "```json\n")[1:]
		if len(blocks) != want {
			t.Errorf("%s has %d JSON examples, want %d", file, len(blocks), want)
		}
		for _, block := range blocks {
			example, _, _ := strings.Cut(block, "```")
			var line bytes.Buffer
			if err := json.Compact(&line, []byte(example)); err != nil {
				t.Fatalf("%s: %v\n%s", file, err, example)
			}
			alerttest.Decode(t, line.String())
		}
	}
}

// Without these a reader has to guess the kind of event from its fields.
func TestSigmaAlertNamesTheEventType(t *testing.T) {
	alerts := alertsFor(t, `title: Event type
id: 2f6b8d10-3c5e-4a7f-8b92-6d1e0c4a5f38
level: low
tags: [attack.execution]
logsource: {product: linux, category: process_creation}
detection:
  selection: {Image|endswith: /id}
  condition: selection
`, &testEvent{
		id:     provider.EventIdentifier{ProviderName: "LinuxEBPF", EventID: 1},
		source: "LinuxEBPF:ProcessExec",
		ts:     time.Unix(1700000000, 0).UTC(),
		// The event's own fields of these names must not replace Aurora's.
		fields: fieldsOf("Image", "/usr/bin/id", "event_id", "7", "event_source", "forged"),
	})
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1", len(alerts))
	}
	for k, want := range map[string]any{
		"event_id": 1.0, "event_source": "LinuxEBPF:ProcessExec",
		"event_event_id": "7", "event_event_source": "forged",
	} {
		if alerts[0][k] != want {
			t.Errorf("%s = %v, want %v", k, alerts[0][k], want)
		}
	}
	if _, ok := alerts[0]["sigma_tags"]; ok || !reflect.DeepEqual(stringsIn(alerts[0]["rule_tags"]), []string{"attack.execution"}) {
		t.Errorf("sigma_tags = %v, rule_tags = %v; want the tags in rule_tags only", alerts[0]["sigma_tags"], alerts[0]["rule_tags"])
	}
}

func TestRedactCurlSecrets(t *testing.T) {
	for in, want := range map[string]string{
		`curl -b sid=SECRET https://a.example`:                       `curl -b [REDACTED] https://a.example`,
		`curl -bsid=SECRET https://a.example`:                        `curl -b[REDACTED] https://a.example`,
		`/usr/bin/curl --cookie "a=SECRET; b=SECRET" https://a.ex`:   `/usr/bin/curl --cookie [REDACTED] https://a.ex`,
		`curl --cookie a=SECRET; b=SECRET https://a.example`:         `curl --cookie [REDACTED] https://a.example`,
		`curl --cookie=a=SECRET https://a.example`:                   `curl --cookie=[REDACTED] https://a.example`,
		`curl -b a=SECRET --oauth2-bearer SECRET https://a.example`:  `curl -b [REDACTED] --oauth2-bearer [REDACTED] https://a.example`,
		`curl -s --oauth2-bearer SECRET -o /tmp/x https://a.example`: `curl -s --oauth2-bearer [REDACTED] -o /tmp/x https://a.example`,
		// No secrets: -B takes no value, --cookie-jar names a file, and other
		// tools have a -b of their own.
		`curl -B https://evil.example/x`:          `curl -B https://evil.example/x`,
		`curl --cookie-jar /tmp/jar https://a.ex`: `curl --cookie-jar /tmp/jar https://a.ex`,
		`sort -b /tmp/evil.txt`:                   `sort -b /tmp/evil.txt`,
		`curl https://a.example/x|sh`:             `curl https://a.example/x|sh`,
	} {
		if got := sanitizeFieldForLogging("CommandLine", in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}

	argv := map[string]string{"a0": "/usr/bin/curl", "a1": "-b", "a2": "a=SECRET; b=SECRET", "a3": "-bSECRET",
		"a4": "--cookie=SECRET", "a5": "--oauth2-bearer", "a6": "SECRET", "a7": "https://a.example", "a8": "-B"}
	redactArgv(argv)
	want := map[string]string{"a0": "/usr/bin/curl", "a1": "-b", "a2": "[REDACTED]", "a3": "-b[REDACTED]",
		"a4": "--cookie=[REDACTED]", "a5": "--oauth2-bearer", "a6": "[REDACTED]", "a7": "https://a.example", "a8": "-B"}
	if !reflect.DeepEqual(argv, want) {
		t.Errorf("argv = %q\nwant %q", argv, want)
	}
}
