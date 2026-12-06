package thorv3

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/NextronSystems/jsonlog/thorlog/parser"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
	log "github.com/sirupsen/logrus"
)

var testTime = time.Date(2026, 12, 2, 10, 45, 1, 851845931, time.FixedZone("CET", 3600))

func newEntry(p *Payload, level log.Level, msg string) *log.Entry {
	data := log.Fields{}
	if p != nil {
		data[PayloadField] = p
	}
	return &log.Entry{Time: testTime, Level: level, Message: msg, Data: data}
}

// parse formats an entry and parses it back with the THOR library, which fails
// on unknown subject types and on matched-field pointers that do not resolve.
func parse(t *testing.T, e *log.Entry) (*thorlog.Assessment, map[string]any) {
	t.Helper()
	f := &Formatter{Hostname: "host1", ScanID: "S-abcdefghijkl"}
	line, err := f.Format(e)
	if err != nil {
		t.Fatal(err)
	}
	if line[len(line)-1] != '\n' || strings.Count(string(line), "\n") != 1 {
		t.Fatalf("output must be exactly one line: %q", line)
	}
	validateAgainstSchema(t, line)
	var raw map[string]any
	if err := json.Unmarshal(line, &raw); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, line)
	}
	ev, err := parser.ParseEvent(line)
	if err != nil {
		t.Fatalf("THOR parser rejected the event: %v\n%s", err, line)
	}
	a, _ := ev.(*thorlog.Assessment)
	if a == nil {
		return nil, raw
	}
	return a, raw
}

func sigmaPayload(eventID uint16, fields map[string]string, matches ...Match) *Payload {
	return &Payload{
		Module:  "Sigma",
		Message: "Sigma match: Test rule",
		EventID: eventID,
		Fields:  fields,
		Score:   ScoreForSigmaLevel("medium"),
		Reasons: []Reason{{
			Summary: "Sigma rule Test rule: selection",
			Signature: Signature{
				Score: 60, Class: ClassSigmaRule, Rulename: "Test rule", ID: "id-1", Author: "me",
				Refs: []string{"https://example.test"}, Tags: []string{"attack.t1"}, Date: "2026-01-01",
				Description: "desc", FalsePositives: []string{"admins"},
			},
			Matches: matches,
		}},
	}
}

func TestEnvelope(t *testing.T) {
	a, raw := parse(t, newEntry(sigmaPayload(1, map[string]string{"Image": "/usr/bin/ssh", "ProcessId": "12"}), log.WarnLevel, "Sigma match"))
	if raw["type"] != "THOR assessment" || raw["log_version"] != "v3.0.0" {
		t.Fatalf("type/log_version = %v/%v", raw["type"], raw["log_version"])
	}
	meta := raw["meta"].(map[string]any)
	for _, k := range []string{"time", "level", "module", "scan_id", "event_id", "hostname"} {
		if _, ok := meta[k]; !ok {
			t.Errorf("meta.%s missing: %v", k, meta)
		}
	}
	if meta["level"] != "Warning" || meta["module"] != "Sigma" || meta["hostname"] != "host1" || meta["scan_id"] != "S-abcdefghijkl" {
		t.Errorf("meta = %v", meta)
	}
	if _, ok := raw["level"]; ok {
		t.Error("v3 has no top-level level")
	}
	if a.Score != 60 || a.ReasonCount != 1 {
		t.Errorf("score/reason_count = %d/%d", a.Score, a.ReasonCount)
	}
}

func TestEveryEventSourceRoundTrips(t *testing.T) {
	cases := []struct {
		name    string
		id      uint16
		fields  map[string]string
		matches []Match
		subject string
		// wantPointers are the JSON pointers the matches must resolve to; "" means no field.
		wantPointers []string
	}{
		{"process", 1, map[string]string{"Image": "/usr/bin/base64", "CommandLine": "base64 -d /tmp/x", "ParentImage": "/bin/bash", "User": "root", "ProcessId": "42", "ParentProcessId": "7", "LogonId": "1000"},
			[]Match{{"Image", "/base64", "/usr/bin/base64"}, {"CommandLine", "-d", "base64 -d /tmp/x"}, {"ParentImage", "", "/bin/bash"}, {"CurrentDirectory", "", "/root"}},
			"process", []string{"/image/path", "/command", "/parent_info/exe", ""}},
		{"network", 3, map[string]string{"Image": "/usr/bin/curl", "ProcessId": "9", "SourceIp": "10.0.0.2", "SourcePort": "5555", "DestinationIp": "1.2.3.4", "DestinationPort": "443", "Protocol": "tcp", "Initiated": "true"},
			[]Match{{"DestinationIp", "", "1.2.3.4"}, {"DestinationPort", "", "443"}, {"Initiated", "", "true"}},
			"process", []string{"/connections/0/remote_ip", "/connections/0/remote_port", ""}},
		{"file", 11, map[string]string{"TargetFilename": "/etc/cron.d/x", "Image": "/usr/bin/vi", "ProcessId": "3"},
			[]Match{{"TargetFilename", "/cron.d/", "/etc/cron.d/x"}, {"Image", "", "/usr/bin/vi"}},
			"file", []string{"/path", ""}},
		{"bpf", 100, map[string]string{"BpfProgramName": "evil", "BpfProgramType": "kprobe", "BpfCommand": "BPF_PROG_LOAD", "Image": "/tmp/loader", "ProcessId": "5", "User": "root"},
			[]Match{{"BpfProgramName", "", "evil"}, {"Image", "", "/tmp/loader"}},
			"eBPF program", []string{"/name", ""}},
		{"audit", 200, map[string]string{"type": "PATH", "name": "/etc/pam.d/common-auth", "key": "password_policy", "exe": "/usr/sbin/cron"},
			[]Match{{"type", "", "PATH"}, {"name", "", "/etc/pam.d/common-auth"}},
			"audit log entry", []string{"/entry/type", "/entry/name"}},
		{"syslog", 300, map[string]string{"message": "Failed password for root", "program": "sshd", "raw": "Dec 2 sshd[1]: Failed password for root"},
			[]Match{{"message", "Failed password", "Failed password for root"}, {"program", "", "sshd"}},
			"log line", []string{"/line", ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, raw := parse(t, newEntry(sigmaPayload(tc.id, tc.fields, tc.matches...), log.WarnLevel, "Sigma match"))
			if got := raw["subject"].(map[string]any)["type"]; got != tc.subject {
				t.Fatalf("subject type = %v, want %v", got, tc.subject)
			}
			if len(a.Reasons) != 1 || len(a.Reasons[0].StringMatches) != len(tc.matches) {
				t.Fatalf("reasons = %+v", a.Reasons)
			}
			for i, want := range tc.wantPointers {
				ms := a.Reasons[0].StringMatches[i]
				got := ""
				if ms.Field != nil {
					got = ms.Field.ToJsonPointer().String()
				}
				if got != want {
					t.Errorf("match %d (%s): field pointer = %q, want %q", i, tc.matches[i].Field, got, want)
				}
			}
		})
	}
}

func TestMatchDataContextAndOffset(t *testing.T) {
	a, _ := parse(t, newEntry(sigmaPayload(1, map[string]string{"CommandLine": "base64 -D /tmp/x"}, Match{"CommandLine", "-d", "base64 -D /tmp/x"}), log.WarnLevel, "x"))
	ms := a.Reasons[0].StringMatches[0]
	if ms.Match.EncodedData != "-D" || ms.Context == nil || ms.Context.EncodedData != "base64 -D /tmp/x" || ms.Offset == nil || *ms.Offset != 7 {
		t.Fatalf("match = %+v (ctx %v, off %v)", ms, ms.Context, ms.Offset)
	}
	// A pattern that is not a substring (regex, glob) matches the whole value.
	a, _ = parse(t, newEntry(sigmaPayload(1, map[string]string{"CommandLine": "abc1"}, Match{"CommandLine", "/ABC[0-9]/", "abc1"}), log.WarnLevel, "x"))
	if ms := a.Reasons[0].StringMatches[0]; ms.Match.EncodedData != "abc1" || ms.Context != nil || ms.Offset != nil {
		t.Fatalf("match = %+v", ms)
	}
}

func TestReasonsAndMatchesAreCapped(t *testing.T) {
	p := sigmaPayload(200, map[string]string{"type": "PATH"})
	p.Reasons = nil
	for i := 0; i < 15; i++ {
		p.Reasons = append(p.Reasons, Reason{Summary: "r", Signature: Signature{Class: ClassSigmaRule}})
	}
	long := strings.Repeat("é", 400)
	p.Reasons[0].Matches = []Match{{"type", "", long}}
	a, _ := parse(t, newEntry(p, log.WarnLevel, "x"))
	if len(a.Reasons) != MaxReasons || a.ReasonCount != 15 {
		t.Fatalf("reasons = %d, reason_count = %d", len(a.Reasons), a.ReasonCount)
	}
	var reasonsIssue, matchIssue bool
	for _, is := range a.Issues {
		if is.Category != thorlog.IssueCategoryTruncated || is.Affected == nil {
			t.Fatalf("issue = %+v", is)
		}
		switch is.Affected.ToJsonPointer().String() {
		case "/reasons":
			reasonsIssue = true
		case "/reasons/0/matched":
			matchIssue = true
		}
	}
	if !reasonsIssue || !matchIssue {
		t.Fatalf("issues = %+v, want a truncation issue for /reasons and /reasons/0/matched", a.Issues)
	}
	if n := len([]rune(a.Reasons[0].StringMatches[0].Match.EncodedData)); n != MaxMatchRunes {
		t.Fatalf("value not cut: %d runes", n)
	}
}

func TestPlainEntryIsAThorMessage(t *testing.T) {
	e := newEntry(nil, log.WarnLevel, "Sigma rule excluded")
	e.Data["rule_path"] = "/r.yml"
	e.Data["count"] = 3
	e.Data["error"] = errString("boom")
	e.Data[PayloadField] = "hidden" // the payload field is never written, whatever it holds
	e.Data["_other"] = "kept"
	_, raw := parse(t, e)
	if raw["type"] != "THOR message" || raw["message"] != "Sigma rule excluded" || raw["log_version"] != "v3.0.0" {
		t.Fatalf("event = %v", raw)
	}
	if raw["meta"].(map[string]any)["level"] != "Warning" {
		t.Fatalf("meta = %v", raw["meta"])
	}
	fields := raw["fields"].(map[string]any)
	if fields["rule_path"] != "/r.yml" || fields["count"] != float64(3) || fields["error"] != "boom" {
		t.Fatalf("fields = %v", fields)
	}
	if _, has := fields[PayloadField]; has {
		t.Fatal("the payload field must not be written")
	}
	if fields["_other"] != "kept" {
		t.Fatalf("only the payload field is internal, fields = %v", fields)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestScoreAndLevelMapping(t *testing.T) {
	for _, tc := range []struct {
		level string
		score int
		want  thorlog.LogLevel
	}{
		{"critical", 90, thorlog.Alert}, {"high", 75, thorlog.Alert}, {"medium", 60, thorlog.Warning},
		{"low", 40, thorlog.Notice}, {"informational", 20, thorlog.Info}, {"", 20, thorlog.Info},
	} {
		if got := ScoreForSigmaLevel(tc.level); got != tc.score {
			t.Errorf("ScoreForSigmaLevel(%q) = %d, want %d", tc.level, got, tc.score)
		}
		if got := LevelForScore(tc.score); got != tc.want {
			t.Errorf("LevelForScore(%d) = %v, want %v", tc.score, got, tc.want)
		}
	}
	if LevelForScore(74) != thorlog.Warning || LevelForScore(59) != thorlog.Notice || LevelForScore(39) != thorlog.Info {
		t.Error("thresholds are 75/60/40")
	}
}

func TestScanID(t *testing.T) {
	id := NewScanID()
	if !strings.HasPrefix(id, "S-") || len(id) != 14 || id == NewScanID() {
		t.Fatalf("scan id %q", id)
	}
}

func TestNetworkConnectionStatusFollowsDirection(t *testing.T) {
	for initiated, want := range map[string]string{"true": "SYN_SENT", "false": "ESTABLISHED"} {
		_, raw := parse(t, newEntry(sigmaPayload(3, map[string]string{
			"Image": "/usr/bin/curl", "Initiated": initiated, "DestinationIp": "1.2.3.4", "DestinationPort": "443",
		}, Match{"DestinationIp", "", "1.2.3.4"}), log.WarnLevel, "x"))
		conns := raw["subject"].(map[string]any)["connections"].([]any)
		if got := conns[0].(map[string]any)["status"]; got != want {
			t.Errorf("Initiated=%s: status = %v, want %s", initiated, got, want)
		}
	}
}

func TestSubjectTimesAreTheEventTime(t *testing.T) {
	eventTime := testTime.Add(-5 * time.Minute)
	p := sigmaPayload(1, map[string]string{"Image": "/bin/x"})
	p.EventTime = eventTime
	_, raw := parse(t, newEntry(p, log.WarnLevel, "x"))
	created, _ := time.Parse(time.RFC3339Nano, raw["subject"].(map[string]any)["created"].(string))
	logged, _ := time.Parse(time.RFC3339Nano, raw["meta"].(map[string]any)["time"].(string))
	if !created.Equal(eventTime) || !logged.Equal(testTime) {
		t.Fatalf("created = %v (want %v), meta.time = %v (want %v)", created, eventTime, logged, testTime)
	}
}

func TestBPFLoaderIsDescribedByItsCommand(t *testing.T) {
	a, raw := parse(t, newEntry(sigmaPayload(100, map[string]string{
		"BpfProgramName": "p", "BpfCommand": "BPF_PROG_LOAD", "Image": "/tmp/loader", "ProcessId": "5",
	}, Match{"BpfProgramName", "", "p"}), log.WarnLevel, "x"))
	if got := raw["subject"].(map[string]any)["link_type"]; got != "" {
		t.Errorf("link_type = %q; a bpf() command says nothing about where the program is attached", got)
	}
	if len(a.Ancestors) != 1 || a.Ancestors[0].Per != "bpf(BPF_PROG_LOAD)" {
		t.Fatalf("ancestors = %+v", a.Ancestors)
	}
}

func TestScoreIsClampedToThePermittedRange(t *testing.T) {
	for in, want := range map[int]int64{250: 100, -5: 0, 100: 100, 0: 0, 42: 42} {
		p := sigmaPayload(200, map[string]string{"type": "PATH"})
		p.Score = in
		a, _ := parse(t, newEntry(p, log.WarnLevel, "x"))
		if a.Score != want {
			t.Errorf("score %d -> %d, want %d", in, a.Score, want)
		}
	}
}

func TestMatchedStringsAreCapped(t *testing.T) {
	p := sigmaPayload(200, map[string]string{"type": "PATH"})
	p.Reasons[0].Matches = nil
	for i := 0; i < 40; i++ {
		p.Reasons[0].Matches = append(p.Reasons[0].Matches, Match{"type", "", "PATH"})
	}
	a, _ := parse(t, newEntry(p, log.WarnLevel, "x"))
	if n := len(a.Reasons[0].StringMatches); n != MaxMatchesPerReason {
		t.Fatalf("%d matched strings, want %d", n, MaxMatchesPerReason)
	}
	for _, is := range a.Issues {
		if is.Category == thorlog.IssueCategoryTruncated && is.Affected.ToJsonPointer().String() == "/reasons/0/matched" {
			return
		}
	}
	t.Fatalf("no truncation issue for /reasons/0/matched: %+v", a.Issues)
}

func TestFormatSurvivesUnencodableFields(t *testing.T) {
	e := newEntry(nil, log.WarnLevel, "odd fields")
	e.Data["channel"] = make(chan int)
	e.Data["nan"] = math.NaN()
	e.Data["ok"] = "fine"
	_, raw := parse(t, e)
	fields := raw["fields"].(map[string]any)
	if fields["ok"] != "fine" || fields["channel"] == nil || fields["nan"] == nil {
		t.Fatalf("fields = %v", fields)
	}
}

func TestEncodeSafelyTurnsAPanicIntoAnError(t *testing.T) {
	line, err := encodeSafely(func() any { panic("broken mapping") })
	if err == nil || line != nil || !strings.Contains(err.Error(), "broken mapping") {
		t.Fatalf("encodeSafely = %q, %v", line, err)
	}
}

func TestBrokenFieldMappingOnlyCostsTheFieldPointer(t *testing.T) {
	// reference() must refuse a pointer that is not part of the subject
	// instead of letting the library panic when the event is encoded.
	subj := buildSubject(1, map[string]string{"Image": "/bin/x"}, testTime)
	if ref := reference(subj.obj, new(string)); ref != nil {
		t.Fatalf("reference to a foreign field = %v, want nil", ref)
	}
	if ref := reference(subj.obj, subj.field("Image")); ref == nil {
		t.Fatal("a field of the subject must give a reference")
	}
}

func TestManyCutValuesGiveOneIssuePerReason(t *testing.T) {
	p := sigmaPayload(200, map[string]string{"type": "PATH"})
	p.Reasons[0].Matches = nil
	for i := 0; i < 25; i++ {
		p.Reasons[0].Matches = append(p.Reasons[0].Matches, Match{"type", "", strings.Repeat("x", 500)})
	}
	a, _ := parse(t, newEntry(p, log.WarnLevel, "x"))
	if len(a.Issues) != 1 || !strings.Contains(a.Issues[0].Description, "Cut 25 matched values") {
		t.Fatalf("issues = %+v, want one summary issue", a.Issues)
	}
}

func TestCreatedIsOnlyClaimedForProcessCreation(t *testing.T) {
	zero := "0001-01-01T00:00:00Z"
	at := testTime.Add(-time.Minute)

	p := sigmaPayload(1, map[string]string{"Image": "/bin/x"})
	p.EventTime = at
	_, raw := parse(t, newEntry(p, log.WarnLevel, "x"))
	if got, _ := time.Parse(time.RFC3339Nano, raw["subject"].(map[string]any)["created"].(string)); !got.Equal(at) {
		t.Errorf("process creation: created = %v, want %v", got, at)
	}

	// A connection, a file write or a bpf() call happens long after the
	// process started: its creation time is unknown, not the event's time.
	for _, id := range []uint16{3, 11, 100} {
		p := sigmaPayload(id, map[string]string{"Image": "/bin/x", "ProcessId": "9", "TargetFilename": "/f"})
		p.EventTime = at
		a, raw := parse(t, newEntry(p, log.WarnLevel, "x"))
		var created any
		if id == 3 {
			created = raw["subject"].(map[string]any)["created"]
		} else {
			created = a.Ancestors[0].Object
			_ = created
			created = raw["ancestors"].([]any)[0].(map[string]any)["object"].(map[string]any)["created"]
		}
		if created != zero {
			t.Errorf("event %d: created = %v, want the zero time (unknown)", id, created)
		}
	}
}

func TestUnknownExecutableIsAnEmptyImageNotNull(t *testing.T) {
	_, raw := parse(t, newEntry(sigmaPayload(1, map[string]string{"ProcessId": "4"}), log.WarnLevel, "x"))
	image, ok := raw["subject"].(map[string]any)["image"].(map[string]any)
	if !ok || image["path"] != "" {
		t.Fatalf("image = %v, want an object with an empty path", raw["subject"].(map[string]any)["image"])
	}
}

// Since #49 an inbound connection (Initiated "false") has the remote client in
// SourceIp/SourcePort and the local listener in DestinationIp/DestinationPort,
// as in Sysmon. THOR's ip/port are the local end, remote_ip/remote_port the
// other one.
func TestInboundConnectionKeepsTheLocalEndLocal(t *testing.T) {
	fields := map[string]string{
		"Image": "/usr/sbin/sshd", "ProcessId": "812", "Protocol": "tcp", "Initiated": "false",
		"SourceIp": "203.0.113.5", "SourcePort": "51544", "DestinationIp": "10.0.0.2", "DestinationPort": "22",
	}
	a, raw := parse(t, newEntry(sigmaPayload(3, fields,
		Match{"SourceIp", "", "203.0.113.5"}, Match{"SourcePort", "", "51544"},
		Match{"DestinationIp", "", "10.0.0.2"}, Match{"DestinationPort", "", "22"}), log.WarnLevel, "x"))
	conn := raw["subject"].(map[string]any)["connections"].([]any)[0].(map[string]any)
	if conn["ip"] != "10.0.0.2" || conn["port"] != float64(22) || conn["remote_ip"] != "203.0.113.5" || conn["remote_port"] != float64(51544) {
		t.Fatalf("inbound connection = %v, want ip 10.0.0.2:22 and remote_ip 203.0.113.5:51544", conn)
	}
	want := []string{"/connections/0/remote_ip", "/connections/0/remote_port", "/connections/0/ip", "/connections/0/port"}
	for i, w := range want {
		ms := a.Reasons[0].StringMatches[i]
		if ms.Field == nil || ms.Field.ToJsonPointer().String() != w {
			t.Errorf("match %d: field = %v, want %s", i, ms.Field, w)
		}
	}

	// An outbound connection keeps Source as the local end.
	fields["Initiated"] = "true"
	fields["SourceIp"], fields["SourcePort"], fields["DestinationIp"], fields["DestinationPort"] = "10.0.0.2", "40000", "198.51.100.7", "443"
	_, raw = parse(t, newEntry(sigmaPayload(3, fields), log.WarnLevel, "x"))
	conn = raw["subject"].(map[string]any)["connections"].([]any)[0].(map[string]any)
	if conn["ip"] != "10.0.0.2" || conn["port"] != float64(40000) || conn["remote_ip"] != "198.51.100.7" || conn["remote_port"] != float64(443) {
		t.Fatalf("outbound connection = %v", conn)
	}
}

// A token found past MaxMatchRunes characters is still the matched data, with
// its offset in the whole value and a context window around it.
func TestMatchPastTheCutKeepsItsEvidence(t *testing.T) {
	cmd := "java -cp /opt/lib/" + strings.Repeat("dep.jar:/opt/lib/", 26) + "app.jar Main -enc SQBFAFgA"
	at := strings.Index(cmd, "-enc")
	if at <= MaxMatchRunes {
		t.Fatalf("test needs the token past the cut, it is at %d", at)
	}
	p := sigmaPayload(1, map[string]string{"CommandLine": cmd}, Match{"CommandLine", "-ENC", cmd})
	a, _ := parse(t, newEntry(p, log.WarnLevel, "x"))
	ms := a.Reasons[0].StringMatches[0]
	if ms.Match.EncodedData != "-enc" {
		t.Fatalf("matched data = %q, want the token -enc", ms.Match.EncodedData)
	}
	if ms.Offset == nil || *ms.Offset != uint64(at) {
		t.Fatalf("offset = %v, want %d", ms.Offset, at)
	}
	// The token is near the end, so the window takes the rest from before it.
	if ms.Context == nil || ms.Context.EncodedData != cmd[len(cmd)-MaxMatchRunes:] {
		t.Fatalf("context = %v, want the last %d characters", ms.Context, MaxMatchRunes)
	}
	if len(a.Issues) != 1 || !strings.Contains(a.Issues[0].Description, "Cut 1 matched values") {
		t.Fatalf("issues = %+v, want one note that the value was cut", a.Issues)
	}

	// In the middle of a long non-ASCII value the window is centred on the
	// token, counts characters, not bytes, and never splits one.
	value := strings.Repeat("é", 300) + "needle" + strings.Repeat("ü", 300)
	got, cut := contextWindow(value, 600, 606, MaxMatchRunes)
	if !cut || got != strings.Repeat("é", 125)+"needle"+strings.Repeat("ü", 125) {
		t.Fatalf("window = %q (cut %v)", got, cut)
	}
	// A value that fits is its own context and is not reported as cut.
	if got, cut := contextWindow("base64 -d x", 7, 9, MaxMatchRunes); cut || got != "base64 -d x" {
		t.Fatalf("short window = %q (cut %v)", got, cut)
	}
}

// Each output formats an alert on its own; all of them must write the same
// meta.event_id for it, and two alerts must not share one.
func TestEveryOutputWritesTheSameEventIDForAnAlert(t *testing.T) {
	eventID := func(f *Formatter, e *log.Entry) string {
		t.Helper()
		line, err := f.Format(e)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal(line, &raw); err != nil {
			t.Fatal(err)
		}
		return raw["meta"].(map[string]any)["event_id"].(string)
	}
	f := NewFormatter()
	alert := newEntry(sigmaPayload(1, map[string]string{"Image": "/bin/x"}), log.WarnLevel, "Sigma match")
	stdout, logfile, tcp := eventID(f, alert), eventID(f, alert), eventID(&Formatter{ScanID: f.ScanID}, alert)
	if stdout == "" || stdout != logfile || stdout != tcp {
		t.Fatalf("one alert got event IDs %q, %q and %q", stdout, logfile, tcp)
	}
	other := newEntry(sigmaPayload(1, map[string]string{"Image": "/bin/x"}), log.WarnLevel, "Sigma match")
	if eventID(f, other) == stdout {
		t.Fatal("two alerts share an event ID")
	}
}
