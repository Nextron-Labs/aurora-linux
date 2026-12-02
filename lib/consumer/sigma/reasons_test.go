package sigma

import (
	"io"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	"github.com/NextronSystems/jsonlog/thorlog/parser"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
	log "github.com/sirupsen/logrus"
)

type auditTestEvent struct{ *testEvent }

func (auditTestEvent) Services() []string { return []string{"auditd"} }

// captureHook keeps every entry a logger emits.
type captureHook struct{ entries []*log.Entry }

func (h *captureHook) Levels() []log.Level { return log.AllLevels }
func (h *captureHook) Fire(e *log.Entry) error {
	cp := *e
	h.entries = append(h.entries, &cp)
	return nil
}

const passwordPolicyRule = `title: Password Policy Discovery - Linux
id: ca94a6db-8106-4737-9ed2-3e3bb826af0a
author: Test Author
level: low
references:
  - https://example.test/ref
logsource:
  product: linux
  service: auditd
detection:
  selection_files:
    type: 'PATH'
    name:
      - '/etc/login.defs'
      - '/etc/pam.d/common-auth'
  selection_chage:
    type: 'EXECVE'
    a0: 'chage'
    a1:
      - '--list'
      - '-l'
  selection_passwd:
    type: 'EXECVE'
    a0: 'passwd'
    a1:
      - '-S'
  condition: 1 of selection_*
`

// alertsFor loads rule, feeds it the events, and returns the match entries.
func alertsFor(t *testing.T, rule string, events ...map[string]string) []*log.Entry {
	t.Helper()
	dir := t.TempDir()
	writeRuleFile(t, dir, "rule.yml", rule)
	hook := &captureHook{}
	l := log.New()
	l.SetOutput(io.Discard)
	l.AddHook(hook)
	c := New(Config{Logger: l, MinLevel: "info", LogsourceServices: []string{"auditd"}})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	hook.entries = nil
	for _, ev := range events {
		if err := c.HandleEvent(auditTestEvent{caseTestEvent(ev)}); err != nil {
			t.Fatal(err)
		}
	}
	var alerts []*log.Entry
	for _, e := range hook.entries {
		if e.Message == "Sigma match" {
			alerts = append(alerts, e)
		}
	}
	return alerts
}

func payloadOf(t *testing.T, e *log.Entry) *thorv3.Payload {
	t.Helper()
	p, ok := e.Data[thorv3.PayloadField].(*thorv3.Payload)
	if !ok {
		t.Fatalf("alert has no THOR payload: %v", e.Data)
	}
	return p
}

func selectionsOf(p *thorv3.Payload) []string {
	var out []string
	for _, r := range p.Reasons {
		out = append(out, r.Summary[strings.LastIndex(r.Summary, "(")+1:len(r.Summary)-1])
	}
	return out
}

func matchedFields(r thorv3.Reason) map[string]string {
	out := map[string]string{}
	for _, m := range r.Matches {
		out[m.Field] = m.Value
	}
	return out
}

func TestReasonsNameTheMatchedSelection(t *testing.T) {
	alerts := alertsFor(t, passwordPolicyRule,
		map[string]string{"type": "PATH", "name": "/etc/pam.d/common-auth", "key": "password_policy"},
		map[string]string{"type": "EXECVE", "a0": "chage", "a1": "-l"},
	)
	if len(alerts) != 2 {
		t.Fatalf("got %d alerts, want 2", len(alerts))
	}

	p := payloadOf(t, alerts[0])
	if got := selectionsOf(p); len(got) != 1 || got[0] != "selection_files" {
		t.Fatalf("file event selections = %v, want only selection_files", got)
	}
	if m := matchedFields(p.Reasons[0]); m["type"] != "PATH" || m["name"] != "/etc/pam.d/common-auth" {
		t.Fatalf("matched = %v", m)
	}
	sig := p.Reasons[0].Signature
	if sig.Rulename != "Password Policy Discovery - Linux" || sig.Author != "Test Author" ||
		sig.ID != "ca94a6db-8106-4737-9ed2-3e3bb826af0a" || len(sig.Refs) != 1 || sig.Class != thorv3.ClassSigmaRule {
		t.Fatalf("signature = %+v", sig)
	}
	if p.Score != thorv3.ScoreForSigmaLevel("low") || p.EventID != 0 || p.Module != "Sigma" {
		t.Fatalf("payload = %+v", p)
	}

	p = payloadOf(t, alerts[1])
	if got := selectionsOf(p); len(got) != 1 || got[0] != "selection_chage" {
		t.Fatalf("chage selections = %v, want only selection_chage", got)
	}
	if m := matchedFields(p.Reasons[0]); m["a0"] != "chage" || m["a1"] != "-l" {
		t.Fatalf("matched = %v", m)
	}

	// The flat fields of the Aurora format name the item too.
	if got, _ := alerts[0].Data["sigma_match_selections"].([]string); len(got) != 1 || got[0] != "selection_files" {
		t.Fatalf("sigma_match_selections = %v", alerts[0].Data["sigma_match_selections"])
	}
	if alerts[0].Data["sigma_match_fields"] == nil || alerts[0].Data["sigma_match_details"] == nil {
		t.Fatal("sigma_match_* fields must still be present")
	}
}

func TestReasonsListEverySelectionThatMatched(t *testing.T) {
	rule := `title: Two items
id: 11111111-1111-4111-8111-111111111111
level: low
logsource: {product: linux, service: auditd}
detection:
  selection_a:
    type: 'EXECVE'
  selection_b:
    a0: 'chage'
  condition: 1 of selection_*
`
	alerts := alertsFor(t, rule, map[string]string{"type": "EXECVE", "a0": "chage"})
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts", len(alerts))
	}
	if got := selectionsOf(payloadOf(t, alerts[0])); strings.Join(got, ",") != "selection_a,selection_b" {
		t.Fatalf("selections = %v, want selection_a then selection_b", got)
	}
}

func TestReasonsIgnoreNegatedFilters(t *testing.T) {
	rule := `title: With filter
id: 22222222-2222-4222-8222-222222222222
level: low
logsource: {product: linux, service: auditd}
detection:
  selection:
    type: 'EXECVE'
  filter_other:
    a0: 'ls'
  condition: selection and not filter_other
`
	alerts := alertsFor(t, rule,
		map[string]string{"type": "EXECVE", "a0": "chage"},
		map[string]string{"type": "EXECVE", "a0": "ls"},
	)
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want 1 (the filtered event must not alert)", len(alerts))
	}
	if got := selectionsOf(payloadOf(t, alerts[0])); len(got) != 1 || got[0] != "selection" {
		t.Fatalf("selections = %v, want only selection", got)
	}
}

func TestReasonsRedactSecrets(t *testing.T) {
	rule := `title: Cmd
id: 33333333-3333-4333-8333-333333333333
level: low
logsource: {product: linux, service: auditd}
detection:
  selection:
    proctitle|contains: 'curl'
  condition: selection
`
	alerts := alertsFor(t, rule, map[string]string{"proctitle": "curl -u admin:hunter2 http://x", "password": "hunter2"})
	p := payloadOf(t, alerts[0])
	for _, m := range p.Reasons[0].Matches {
		if strings.Contains(m.Value, "hunter2") {
			t.Fatalf("secret in match %+v", m)
		}
	}
	for k, v := range p.Fields {
		if strings.Contains(v, "hunter2") {
			t.Fatalf("secret in payload field %s=%q", k, v)
		}
	}
}

func TestReasonsForKeywordSelection(t *testing.T) {
	rule := `title: Keywords
id: 44444444-4444-4444-8444-444444444444
level: low
logsource: {product: linux, service: auditd}
detection:
  keywords:
    - 'needle'
  condition: keywords
`
	alerts := alertsFor(t, rule, map[string]string{"message": "a needle here"})
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts", len(alerts))
	}
	p := payloadOf(t, alerts[0])
	if got := selectionsOf(p); len(got) != 1 || got[0] != "keywords" {
		t.Fatalf("selections = %v, want the keywords item", got)
	}
	if len(p.Reasons[0].Matches) != 0 {
		t.Fatalf("a keyword item has no fields, matches = %v", p.Reasons[0].Matches)
	}
}

func TestReasonsAreDeterministic(t *testing.T) {
	rule := `title: Order
id: 55555555-5555-4555-8555-555555555555
level: low
logsource: {product: linux, service: auditd}
detection:
  selection_z:
    Zeta: 'z'
    Alpha: 'a'
    Mid|contains: 'm'
  selection_a:
    Beta: 'b'
  condition: 1 of selection_*
`
	ev := map[string]string{"Zeta": "z", "Alpha": "a", "Mid": "xmx", "Beta": "b"}
	for i := 0; i < 30; i++ {
		p := payloadOf(t, alertsFor(t, rule, ev)[0])
		if got := selectionsOf(p); strings.Join(got, ",") != "selection_a,selection_z" {
			t.Fatalf("reasons not sorted by item: %v", got)
		}
		var fields []string
		for _, m := range p.Reasons[1].Matches {
			fields = append(fields, m.Field)
		}
		if strings.Join(fields, ",") != "Alpha,Mid,Zeta" {
			t.Fatalf("matches not sorted by field: %v", fields)
		}
	}
}

// TestAlertIsAValidThorV3Event runs a real alert through the THOR v3 formatter
// and the THOR library's own parser.
func TestAlertIsAValidThorV3Event(t *testing.T) {
	alerts := alertsFor(t, passwordPolicyRule,
		map[string]string{"type": "PATH", "name": "/etc/pam.d/common-auth", "key": "password_policy"})
	line, err := (&thorv3.Formatter{Hostname: "h", ScanID: "S-abcdefghijkl"}).Format(alerts[0])
	if err != nil {
		t.Fatal(err)
	}
	ev, err := parser.ParseEvent(line)
	if err != nil {
		t.Fatalf("THOR parser rejected the alert: %v\n%s", err, line)
	}
	a := ev.(*thorlog.Assessment)
	if a.Meta.Mod != "Sigma" || a.Meta.Lvl != thorlog.Notice || a.Score != 40 {
		t.Fatalf("meta/score = %+v / %d", a.Meta, a.Score)
	}
	if len(a.Reasons) != 1 || !strings.Contains(a.Reasons[0].Summary, "selection_files") {
		t.Fatalf("reasons = %+v", a.Reasons)
	}
	if a.Reasons[0].Class != thorlog.ClassSigmaRule || a.Reasons[0].Rulename != "Password Policy Discovery - Linux" {
		t.Fatalf("signature = %+v", a.Reasons[0].Signature)
	}
	// Matches are sorted by field: name, then type.
	var pointers []string
	for _, m := range a.Reasons[0].StringMatches {
		pointers = append(pointers, m.Field.ToJsonPointer().String())
	}
	if strings.Join(pointers, ",") != "/entry/name,/entry/type" {
		t.Fatalf("match pointers = %v, want /entry/name,/entry/type", pointers)
	}
	// The legacy formatters must not print the internal payload.
	if strings.Contains(string(line), "_thor") {
		t.Fatal("internal field leaked into the THOR event")
	}
}

// TestReasonsRedactArguments covers redaction that depends on the arguments
// around a value: the argument after "curl -u" is a credential, and rules can
// match it.
func TestReasonsRedactArguments(t *testing.T) {
	rule := `title: Curl user
id: 77777777-7777-4777-8777-777777777777
level: low
logsource: {product: linux, service: auditd}
detection:
  selection:
    a0: 'curl'
    a2|contains: 'admin'
  condition: selection
`
	alerts := alertsFor(t, rule, map[string]string{"a0": "curl", "a1": "-u", "a2": "admin:hunter2", "a3": "http://x"})
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts", len(alerts))
	}
	p := payloadOf(t, alerts[0])
	found := false
	for _, m := range p.Reasons[0].Matches {
		if m.Field == "a2" {
			found = true
		}
		if strings.Contains(m.Value, "hunter2") || strings.Contains(m.Pattern, "hunter2") {
			t.Fatalf("credential in match %+v", m)
		}
	}
	if !found {
		t.Fatalf("matches = %+v, want one for a2", p.Reasons[0].Matches)
	}
	for k, v := range p.Fields {
		if strings.Contains(v, "hunter2") {
			t.Fatalf("credential in payload field %s=%q", k, v)
		}
	}
}

type procTestEvent struct{ *testEvent }

func (procTestEvent) ID() provider.EventIdentifier {
	return provider.EventIdentifier{ProviderName: "LinuxEBPF", EventID: 1}
}

// TestThorLineHasNoCredentials formats real alerts and searches the final
// line, including the subject, the match strings and the parent's command line.
func TestThorLineHasNoCredentials(t *testing.T) {
	rule := `title: Curl
id: 88888888-8888-4888-8888-888888888888
level: low
logsource: {product: linux, category: process_creation}
detection:
  selection:
    Image|endswith: '/curl'
  condition: selection
`
	dir := t.TempDir()
	writeRuleFile(t, dir, "r.yml", rule)
	hook := &captureHook{}
	l := log.New()
	l.SetOutput(io.Discard)
	l.AddHook(hook)
	c := New(Config{Logger: l, MinLevel: "info"})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}

	for _, cmd := range []string{
		"curl -u admin:hunter2 http://x",
		"curl --cookie session=hunter2 http://x",
		"curl -b session=hunter2 http://x",
		"curl --oauth2-bearer hunter2 http://x",
		"curl -H 'Authorization: Bearer hunter2' http://x",
		"curl http://user:hunter2@x",
		"curl -d password=hunter2 http://x",
	} {
		hook.entries = nil
		ev := caseTestEvent(map[string]string{
			"Image": "/usr/bin/curl", "CommandLine": cmd,
			"ParentImage": "/bin/bash", "ParentCommandLine": "bash -c '" + cmd + "'", "ProcessId": "4",
		})
		if err := c.HandleEvent(procTestEvent{ev}); err != nil {
			t.Fatal(err)
		}
		var alert *log.Entry
		for _, e := range hook.entries {
			if e.Message == "Sigma match" {
				alert = e
			}
		}
		if alert == nil {
			t.Fatalf("%q: no alert", cmd)
		}
		line, err := (&thorv3.Formatter{Hostname: "h", ScanID: "S-abcdefghijkl"}).Format(alert)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(line), "hunter2") {
			t.Errorf("%q: credential in the THOR line:\n%s", cmd, line)
		}
	}
}
