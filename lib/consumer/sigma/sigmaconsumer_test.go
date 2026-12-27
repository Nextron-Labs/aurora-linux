package sigma

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	sigmaengine "github.com/Nextron-Labs/aurora-linux/third_party/go-sigma-rule-engine"
	log "github.com/sirupsen/logrus"
)

func TestAllowMatchDisabledThrottleAllowsAll(t *testing.T) {
	consumer := New(Config{
		ThrottleRate:  0,
		ThrottleBurst: 1,
	})

	for i := 0; i < 10; i++ {
		if !consumer.allowMatch("rule-1") {
			t.Fatalf("allowMatch() denied match %d with throttle disabled", i+1)
		}
	}
}

func TestAllowMatchEnabledThrottleLimitsBurst(t *testing.T) {
	consumer := New(Config{
		ThrottleRate:  0.001,
		ThrottleBurst: 1,
	})

	if !consumer.allowMatch("rule-1") {
		t.Fatal("first match should be allowed")
	}
	if consumer.allowMatch("rule-1") {
		t.Fatal("second immediate match should be throttled")
	}
}

func TestAllowMatchPerRuleIsolation(t *testing.T) {
	consumer := New(Config{
		ThrottleRate:  0.001, // very slow refill
		ThrottleBurst: 1,
	})

	// Rule-A uses its burst.
	if !consumer.allowMatch("rule-A") {
		t.Fatal("rule-A first match should be allowed")
	}
	if consumer.allowMatch("rule-A") {
		t.Fatal("rule-A second match should be throttled")
	}

	// Rule-B should have its own separate limiter.
	if !consumer.allowMatch("rule-B") {
		t.Fatal("rule-B first match should be allowed (independent of rule-A)")
	}
	if consumer.allowMatch("rule-B") {
		t.Fatal("rule-B second match should be throttled")
	}
}

func TestAllowMatchBurstSizeRespected(t *testing.T) {
	consumer := New(Config{
		ThrottleRate:  0.001, // very slow refill
		ThrottleBurst: 3,
	})

	// Should allow exactly 3 matches in burst.
	for i := 0; i < 3; i++ {
		if !consumer.allowMatch("rule-1") {
			t.Fatalf("match %d should be allowed within burst of 3", i+1)
		}
	}
	// 4th should be throttled.
	if consumer.allowMatch("rule-1") {
		t.Fatal("4th match should be throttled (burst=3)")
	}
}

func TestAllowMatchDefaultBurstWhenNotSet(t *testing.T) {
	consumer := New(Config{
		ThrottleRate:  1.0,
		ThrottleBurst: 0, // should default to 5
	})

	if consumer.throttleBurst != 5 {
		t.Fatalf("default burst = %d, want 5", consumer.throttleBurst)
	}
}

func TestInitializeWithRulesFailsWhenNoRulesAreLoadable(t *testing.T) {
	ruleDir := t.TempDir()
	badRulePath := filepath.Join(ruleDir, "bad.yml")
	if err := os.WriteFile(badRulePath, []byte("title: [broken"), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	consumer := New(Config{})
	err := consumer.InitializeWithRules([]string{ruleDir})
	if err == nil {
		t.Fatal("InitializeWithRules() expected error when no rules are loadable")
	}
	if !strings.Contains(err.Error(), "no loadable Sigma rules") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInitializeWithRulesAppliesMinLevelFilter(t *testing.T) {
	ruleDir := t.TempDir()
	const lowID = "11111111-1111-1111-1111-111111111111"
	const highID = "22222222-2222-2222-2222-222222222222"

	writeRuleFile(t, ruleDir, "low.yml", fmt.Sprintf(`title: Low Rule
id: %s
status: test
author: unit
level: low
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: "/lowbin"
  condition: selection
`, lowID))
	writeRuleFile(t, ruleDir, "high.yml", fmt.Sprintf(`title: High Rule
id: %s
status: test
author: unit
level: high
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: "/highbin"
  condition: selection
`, highID))

	consumer := New(Config{MinLevel: "medium"})
	if err := consumer.InitializeWithRules([]string{ruleDir}); err != nil {
		t.Fatalf("InitializeWithRules() error = %v", err)
	}

	if got := len(consumer.ruleset.Rules); got != 1 {
		t.Fatalf("expected 1 loaded rule after --min-level filtering, got %d", got)
	}
	if got := consumer.lookupRuleLevel(lowID); got != "" {
		t.Fatalf("low-level rule should be filtered out, lookupRuleLevel() = %q", got)
	}
	if got := consumer.lookupRuleLevel(highID); got != "high" {
		t.Fatalf("expected high-level rule, got %q", got)
	}

	results := consumer.EvalFieldsMap(map[string]string{
		"Image": "/usr/bin/highbin",
	})
	if len(results) != 1 {
		t.Fatalf("expected 1 match after filtering, got %d", len(results))
	}
	if results[0].ID != highID {
		t.Fatalf("expected high rule ID, got %q", results[0].ID)
	}
}

func TestEmitMatchDoesNotAllowReservedFieldOverride(t *testing.T) {
	var out bytes.Buffer
	logger := log.New()
	logger.SetOutput(&out)
	logger.SetFormatter(&logging.JSONFormatter{}) // Aurora's: writes the alert level

	consumer := New(Config{Logger: logger})
	event := &testEvent{
		ts: time.Unix(1700000000, 0).UTC(),
		fields: enrichment.DataFieldsMap{
			"rule_id":   enrichment.NewStringValue("attacker-rule"),
			"timestamp": enrichment.NewStringValue("attacker-ts"),
			"level":     enrichment.NewStringValue("attacker-level"),
			"message":   enrichment.NewStringValue("sshd line"),
			"ApiToken":  enrichment.NewStringValue("super-secret-token"),
			"CommandLine": enrichment.NewStringValue(
				`curl --password hunter2 --token abc123 --url http://example.test`,
			),
			"Image": enrichment.NewStringValue("/bin/bash"),
		},
	}

	consumer.emitMatch(event, sigmaengine.Result{
		ID:    "real-rule",
		Title: "Real Rule",
	})

	var logged map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &logged); err != nil {
		t.Fatalf("failed to decode logged JSON: %v", err)
	}

	if got, _ := logged["rule_id"].(string); got != "real-rule" {
		t.Fatalf("rule_id override detected, got %q", got)
	}
	if got, _ := logged["event_rule_id"].(string); got != "attacker-rule" {
		t.Fatalf("expected attacker field to be namespaced, got %q", got)
	}
	if got, _ := logged["event_timestamp"].(string); got != "attacker-ts" {
		t.Fatalf("expected colliding timestamp to be namespaced, got %q", got)
	}
	// timestamp, level and message are written by the formatter: the event's
	// own fields of those names must survive under event_*.
	if got, _ := logged["timestamp"].(string); got != "2023-11-14T22:13:20Z" {
		t.Fatalf("timestamp = %q, want the event time", got)
	}
	if got, _ := logged["event_level"].(string); got != "attacker-level" {
		t.Fatalf("event_level = %q, want attacker-level", got)
	}
	if got, _ := logged["level"].(string); got != "medium" {
		t.Fatalf("level = %q, want medium (rule without a level)", got)
	}
	if got, _ := logged["event_message"].(string); got != "sshd line" {
		t.Fatalf("event_message = %q, want the event's message", got)
	}
	if got, _ := logged["message"].(string); got != "Sigma match" {
		t.Fatalf("message = %q, want Sigma match", got)
	}
	if got, _ := logged["ApiToken"].(string); got != "[REDACTED]" {
		t.Fatalf("expected sensitive field redaction, got %q", got)
	}
	if got, _ := logged["CommandLine"].(string); strings.Contains(got, "hunter2") || strings.Contains(got, "abc123") {
		t.Fatalf("expected command-line secret redaction, got %q", got)
	}
}

func TestHandleEventIncludesRuleMetadataAndMatchEvidence(t *testing.T) {
	ruleDir := t.TempDir()
	const ruleID = "c248c896-e412-4279-8c15-1c558067b6fa"

	writeRuleFile(t, ruleDir, "whoami_all.yml", fmt.Sprintf(`title: Enumerate All Information With Whoami.EXE
id: %s
status: experimental
description: Detects the execution of "whoami.exe" with the "/all" flag
author: Unit Tester
date: 2026-02-01
modified: 2026-02-02
references:
  - https://example.com/reference
falsepositives:
  - Unknown
tags:
  - attack.discovery
  - attack.t1033
level: medium
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: "/whoami"
    CommandLine|contains: " /all"
  condition: selection
`, ruleID))

	var out bytes.Buffer
	logger := log.New()
	logger.SetOutput(&out)
	logger.SetFormatter(&logging.JSONFormatter{}) // Aurora's: writes the alert level

	consumer := New(Config{
		Logger:   logger,
		MinLevel: "info",
	})
	if err := consumer.InitializeWithRules([]string{ruleDir}); err != nil {
		t.Fatalf("InitializeWithRules() error = %v", err)
	}

	event := &testEvent{
		ts: time.Unix(1700000000, 0).UTC(),
		fields: enrichment.DataFieldsMap{
			"Image":       enrichment.NewStringValue("/usr/bin/whoami"),
			"CommandLine": enrichment.NewStringValue("whoami /all"),
			"ProcessId":   enrichment.NewStringValue("1234"),
		},
	}
	if err := consumer.HandleEvent(event); err != nil {
		t.Fatalf("HandleEvent() error = %v", err)
	}

	var logged map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &logged); err != nil {
		t.Fatalf("failed to decode logged JSON: %v", err)
	}

	if got, _ := logged["rule_author"].(string); got != "Unit Tester" {
		t.Fatalf("rule_author = %q, want Unit Tester", got)
	}
	if got, _ := logged["rule_description"].(string); got == "" {
		t.Fatal("rule_description should be present")
	}
	if got, _ := logged["rule_date"].(string); got != "2026-02-01" {
		t.Fatalf("rule_date = %q, want 2026-02-01", got)
	}
	if got, _ := logged["rule_modified"].(string); got != "2026-02-02" {
		t.Fatalf("rule_modified = %q, want 2026-02-02", got)
	}
	if got, _ := logged["rule_level"].(string); got != "medium" {
		t.Fatalf("rule_level = %q, want medium", got)
	}
	if got, _ := logged["level"].(string); got != "medium" {
		t.Fatalf("level = %q, want medium for medium rule", got)
	}
	if _, exists := logged["sigma_level"]; exists {
		t.Fatalf("sigma_level should not be present, got %#v", logged["sigma_level"])
	}

	gotFields := toStringSetFromAnySlice(logged["sigma_match_fields"])
	if _, ok := gotFields["CommandLine"]; !ok {
		t.Fatalf("sigma_match_fields missing CommandLine: %#v", logged["sigma_match_fields"])
	}
	if _, ok := gotFields["Image"]; !ok {
		t.Fatalf("sigma_match_fields missing Image: %#v", logged["sigma_match_fields"])
	}

	details, ok := logged["sigma_match_details"].(map[string]interface{})
	if !ok {
		t.Fatalf("sigma_match_details has unexpected type: %T", logged["sigma_match_details"])
	}
	cmdDetails := toStringSetFromAnySlice(details["CommandLine"])
	if _, ok := cmdDetails[" /all"]; !ok {
		t.Fatalf("expected CommandLine match detail for ' /all', got %#v", details["CommandLine"])
	}
	imageDetails := toStringSetFromAnySlice(details["Image"])
	if _, ok := imageDetails["/whoami"]; !ok {
		t.Fatalf("expected Image match detail for '/whoami', got %#v", details["Image"])
	}

	matchStrings := toStringSetFromAnySlice(logged["sigma_match_strings"])
	if _, ok := matchStrings["selection: ' /all' in CommandLine"]; !ok {
		t.Fatalf("expected sigma_match_strings to include CommandLine reason, got %#v", logged["sigma_match_strings"])
	}
	if _, ok := matchStrings["selection: '/whoami' in Image"]; !ok {
		t.Fatalf("expected sigma_match_strings to include Image reason, got %#v", logged["sigma_match_strings"])
	}
}

func TestSanitizeFieldForLoggingRedactsByKeyName(t *testing.T) {
	got := sanitizeFieldForLogging("dbPassword", "letmein")
	if got != "[REDACTED]" {
		t.Fatalf("expected redaction for sensitive key name, got %q", got)
	}
}

func TestSanitizeFieldForLoggingRedactsCommandLineSecrets(t *testing.T) {
	in := `python app.py --password s3cr3t token=abc123`
	got := sanitizeFieldForLogging("CommandLine", in)
	if strings.Contains(got, "s3cr3t") || strings.Contains(got, "abc123") {
		t.Fatalf("expected command line redaction, got %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker in command line, got %q", got)
	}
}

func TestLookupRuleLevelUsesPrecomputedMap(t *testing.T) {
	consumer := New(Config{})
	consumer.ruleLevels["rule-1"] = "critical"

	if got := consumer.lookupRuleLevel("rule-1"); got != "critical" {
		t.Fatalf("lookupRuleLevel() = %q, want critical", got)
	}
	if got := consumer.lookupRuleLevel("missing"); got != "" {
		t.Fatalf("lookupRuleLevel() = %q, want empty string for missing ID", got)
	}
}

func TestAlertLevelForRule(t *testing.T) {
	tests := []struct {
		input    string
		want     logging.AlertLevel
		logLevel log.Level
	}{
		{input: "informational", want: logging.LevelInformational, logLevel: log.InfoLevel},
		{input: "info", want: logging.LevelInformational, logLevel: log.InfoLevel},
		{input: "low", want: logging.LevelLow, logLevel: log.InfoLevel},
		{input: "Medium", want: logging.LevelMedium, logLevel: log.WarnLevel},
		{input: "high", want: logging.LevelHigh, logLevel: log.ErrorLevel},
		{input: "critical", want: logging.LevelCritical, logLevel: log.ErrorLevel},
		{input: "unknown", want: logging.LevelMedium, logLevel: log.WarnLevel},
		{input: "", want: logging.LevelMedium, logLevel: log.WarnLevel},
	}

	for _, tc := range tests {
		got := alertLevelForRule(tc.input)
		if got != tc.want {
			t.Fatalf("alertLevelForRule(%q) = %q, want %q", tc.input, got, tc.want)
		}
		if got.LogLevel() != tc.logLevel {
			t.Fatalf("alertLevelForRule(%q).LogLevel() = %v, want %v", tc.input, got.LogLevel(), tc.logLevel)
		}
	}
}

func TestIsValidMinLevel(t *testing.T) {
	tests := []struct {
		level string
		want  bool
	}{
		{level: "info", want: true},
		{level: "INFO", want: true},
		{level: "  info  ", want: true},
		{level: "informational", want: true},
		{level: "low", want: true},
		{level: "medium", want: true},
		{level: "high", want: true},
		{level: "critical", want: true},
		{level: "CRITICAL", want: true},
		{level: "invalid", want: false},
		{level: "", want: false},
		{level: "debug", want: false},
		{level: "warning", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.level, func(t *testing.T) {
			got := IsValidMinLevel(tc.level)
			if got != tc.want {
				t.Fatalf("IsValidMinLevel(%q) = %v, want %v", tc.level, got, tc.want)
			}
		})
	}
}

func TestSigmaConsumerName(t *testing.T) {
	consumer := New(Config{})
	got := consumer.Name()
	if got != "SigmaConsumer" {
		t.Fatalf("Name() = %q, want SigmaConsumer", got)
	}
}

func TestSigmaConsumerInitialize(t *testing.T) {
	consumer := New(Config{})
	err := consumer.Initialize()
	if err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
}

func TestSigmaConsumerClose(t *testing.T) {
	consumer := New(Config{})
	err := consumer.Close()
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestSigmaConsumerMatches(t *testing.T) {
	consumer := New(Config{})

	// Initially should be 0
	if got := consumer.Matches(); got != 0 {
		t.Fatalf("Matches() = %d, want 0", got)
	}

	// After adding via atomic
	consumer.matches.Add(5)
	if got := consumer.Matches(); got != 5 {
		t.Fatalf("Matches() = %d, want 5", got)
	}

	consumer.matches.Add(3)
	if got := consumer.Matches(); got != 8 {
		t.Fatalf("Matches() = %d, want 8", got)
	}
}

func TestSigmaEventWrapperKeywords(t *testing.T) {
	event := &testEvent{
		fields: enrichment.DataFieldsMap{
			"Image":       enrichment.NewStringValue("/bin/bash"),
			"CommandLine": enrichment.NewStringValue("bash -c echo"),
		},
	}
	wrapper := &sigmaEventWrapper{event: event}

	keywords, ok := wrapper.Keywords()
	if !ok {
		t.Fatal("Keywords() returned false")
	}
	if len(keywords) != 2 {
		t.Fatalf("Keywords() len = %d, want 2", len(keywords))
	}

	// Check that both field values are included
	keywordSet := make(map[string]bool)
	for _, kw := range keywords {
		keywordSet[kw] = true
	}
	if !keywordSet["/bin/bash"] || !keywordSet["bash -c echo"] {
		t.Fatalf("Keywords() = %v, expected [/bin/bash, bash -c echo]", keywords)
	}
}

func TestSigmaEventWrapperKeywordsEmpty(t *testing.T) {
	event := &testEvent{fields: enrichment.DataFieldsMap{}}
	wrapper := &sigmaEventWrapper{event: event}

	keywords, ok := wrapper.Keywords()
	if ok {
		t.Fatal("Keywords() should return false for empty fields")
	}
	if keywords != nil {
		t.Fatalf("Keywords() = %v, want nil", keywords)
	}
}

func TestSigmaEventWrapperForReplayKeywords(t *testing.T) {
	wrapper := &sigmaEventWrapperForReplay{
		fields: map[string]string{
			"Image":       "/bin/bash",
			"CommandLine": "bash -c echo",
		},
	}

	keywords, ok := wrapper.Keywords()
	if !ok {
		t.Fatal("Keywords() returned false")
	}
	if len(keywords) != 2 {
		t.Fatalf("Keywords() len = %d, want 2", len(keywords))
	}
}

func TestSigmaEventWrapperForReplayKeywordsEmpty(t *testing.T) {
	wrapper := &sigmaEventWrapperForReplay{fields: map[string]string{}}

	keywords, ok := wrapper.Keywords()
	if ok {
		t.Fatal("Keywords() should return false for empty fields")
	}
	if keywords != nil {
		t.Fatalf("Keywords() = %v, want nil", keywords)
	}
}

func TestSigmaEventWrapperForReplaySelect(t *testing.T) {
	wrapper := &sigmaEventWrapperForReplay{
		fields: map[string]string{
			"Image": "/bin/bash",
		},
	}

	// Existing key
	val, ok := wrapper.Select("Image")
	if !ok || val != "/bin/bash" {
		t.Fatalf("Select(Image) = (%v, %v), want (/bin/bash, true)", val, ok)
	}

	// Missing key
	val, ok = wrapper.Select("NonExistent")
	if ok {
		t.Fatalf("Select(NonExistent) = (%v, %v), want (_, false)", val, ok)
	}
}

func TestFormatMatchMessage(t *testing.T) {
	event := &testEvent{
		fields: enrichment.DataFieldsMap{
			"Image":       enrichment.NewStringValue("/usr/bin/whoami"),
			"CommandLine": enrichment.NewStringValue("whoami /all"),
			"ProcessId":   enrichment.NewStringValue("1234"),
		},
	}
	result := sigmaengine.Result{
		ID:    "test-rule-id",
		Title: "Test Rule",
	}

	got := FormatMatchMessage(event, result, "medium")
	if !strings.Contains(got, "[medium]") {
		t.Fatalf("FormatMatchMessage() missing level, got %q", got)
	}
	if !strings.Contains(got, "test-rule-id") {
		t.Fatalf("FormatMatchMessage() missing rule ID, got %q", got)
	}
	if !strings.Contains(got, "PID=1234") {
		t.Fatalf("FormatMatchMessage() missing PID, got %q", got)
	}
	if !strings.Contains(got, "Image=/usr/bin/whoami") {
		t.Fatalf("FormatMatchMessage() missing Image, got %q", got)
	}
	if !strings.Contains(got, "CommandLine=whoami /all") {
		t.Fatalf("FormatMatchMessage() missing CommandLine, got %q", got)
	}
}

func TestFormatMatchMessageEmptyFields(t *testing.T) {
	event := &testEvent{fields: enrichment.DataFieldsMap{}}
	result := sigmaengine.Result{ID: "rule-123"}

	got := FormatMatchMessage(event, result, "high")
	if !strings.Contains(got, "[high]") {
		t.Fatalf("FormatMatchMessage() missing level, got %q", got)
	}
	if !strings.Contains(got, "rule-123") {
		t.Fatalf("FormatMatchMessage() missing rule ID, got %q", got)
	}
}

func TestHandleEventNoRuleset(t *testing.T) {
	consumer := New(Config{})
	// Don't call InitializeWithRules, so ruleset is nil

	event := &testEvent{
		fields: enrichment.DataFieldsMap{
			"Image": enrichment.NewStringValue("/bin/bash"),
		},
	}

	err := consumer.HandleEvent(event)
	if err != nil {
		t.Fatalf("HandleEvent() error = %v", err)
	}
	// Should return early without error when ruleset is nil
}

func TestEvalFieldsMapNoRuleset(t *testing.T) {
	consumer := New(Config{})
	// Don't call InitializeWithRules

	results := consumer.EvalFieldsMap(map[string]string{
		"Image": "/bin/bash",
	})

	if results != nil {
		t.Fatalf("EvalFieldsMap() = %v, want nil when ruleset is nil", results)
	}
}

func TestLookupRuleLevelNilMap(t *testing.T) {
	consumer := New(Config{})
	consumer.ruleLevels = nil

	got := consumer.lookupRuleLevel("any-id")
	if got != "" {
		t.Fatalf("lookupRuleLevel() = %q, want empty string for nil map", got)
	}
}

func BenchmarkLookupRuleLevel(b *testing.B) {
	consumer := New(Config{})
	for i := 0; i < 2000; i++ {
		consumer.ruleLevels["rule-"+strconv.Itoa(i)] = "medium"
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = consumer.lookupRuleLevel("rule-1500")
	}
}

type testEvent struct {
	id     provider.EventIdentifier
	source string // "test" if empty
	ts     time.Time
	fields enrichment.DataFieldsMap
}

func (e *testEvent) ID() provider.EventIdentifier { return e.id }
func (e *testEvent) Process() uint32              { return 0 }
func (e *testEvent) Source() string {
	if e.source == "" {
		return "test"
	}
	return e.source
}
func (e *testEvent) Time() time.Time { return e.ts }
func (e *testEvent) Value(fieldname string) enrichment.DataValue {
	return e.fields.Value(fieldname)
}
func (e *testEvent) ForEach(fn func(key string, value string)) { e.fields.ForEach(fn) }

func writeRuleFile(t *testing.T, dir, fileName, content string) {
	t.Helper()
	path := filepath.Join(dir, fileName)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
}

func toStringSetFromAnySlice(value interface{}) map[string]struct{} {
	out := make(map[string]struct{})
	slice, ok := value.([]interface{})
	if !ok {
		return out
	}
	for _, item := range slice {
		str, ok := item.(string)
		if !ok {
			continue
		}
		out[str] = struct{}{}
	}
	return out
}

// A "selection and not filter" rule must alert, with match evidence, when the
// event has no filter field at all. The engine used to treat that as "rule not
// applicable" and stay silent.
func TestSelectionAndNotFilterAlertsWhenFilterFieldIsAbsent(t *testing.T) {
	ruleDir := t.TempDir()
	writeRuleFile(t, ruleDir, "whoami_not_bash.yml", `title: Whoami Not From Bash
id: 6f2b3e9a-3c1d-4f0e-9b61-2d7c5a8e4a10
status: test
description: Whoami outside of an interactive shell
author: Unit Tester
date: 2026-02-01
level: medium
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: "/whoami"
  filter:
    ParentImage|endswith: "/bash"
  condition: selection and not filter
`)

	cases := []struct {
		name      string
		fields    enrichment.DataFieldsMap
		wantAlert bool
	}{
		{"filter field absent", enrichment.DataFieldsMap{
			"Image": enrichment.NewStringValue("/usr/bin/whoami"),
		}, true},
		{"filter field present and matching", enrichment.DataFieldsMap{
			"Image":       enrichment.NewStringValue("/usr/bin/whoami"),
			"ParentImage": enrichment.NewStringValue("/bin/bash"),
		}, false},
		{"filter field present and not matching", enrichment.DataFieldsMap{
			"Image":       enrichment.NewStringValue("/usr/bin/whoami"),
			"ParentImage": enrichment.NewStringValue("/usr/sbin/sshd"),
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			logger := log.New()
			logger.SetOutput(&out)
			logger.SetFormatter(&log.JSONFormatter{DisableTimestamp: true, DisableHTMLEscape: true})
			consumer := New(Config{Logger: logger, MinLevel: "info"})
			if err := consumer.InitializeWithRules([]string{ruleDir}); err != nil {
				t.Fatalf("InitializeWithRules() error = %v", err)
			}
			event := &testEvent{ts: time.Unix(1700000000, 0).UTC(), fields: c.fields}
			if err := consumer.HandleEvent(event); err != nil {
				t.Fatalf("HandleEvent() error = %v", err)
			}
			if !c.wantAlert {
				if bytes.Contains(out.Bytes(), []byte("Whoami Not From Bash")) {
					t.Fatalf("unexpected alert: %s", out.String())
				}
				return
			}
			var logged map[string]interface{}
			if err := json.Unmarshal(out.Bytes(), &logged); err != nil {
				t.Fatalf("no alert was logged (%v): %q", err, out.String())
			}
			fields := toStringSetFromAnySlice(logged["sigma_match_fields"])
			if _, ok := fields["Image"]; !ok {
				t.Fatalf("alert has no match evidence for Image: %#v", logged["sigma_match_fields"])
			}
		})
	}
}

// Integer ports, |cidr and "not 1 of filter_*" together, as in SigmaHQ's
// "Potential Malware Callback" rule: connections to listed ports alert unless
// the destination is a local or private address.
func TestCallbackPortRuleWithCIDRFilter(t *testing.T) {
	ruleDir := t.TempDir()
	writeRuleFile(t, ruleDir, "callback_port.yml", `title: Callback Port To Public Address
id: 0b5c1d2e-7a41-4c0e-8f3a-9d6b2e1c7f55
status: test
description: Outbound connection to a typical callback port, local ranges excluded
author: Unit Tester
date: 2026-02-01
level: high
logsource:
  product: linux
  category: network_connection
detection:
  selection:
    Initiated: 'true'
    DestinationPort:
      - 4444
      - 8531
  filter_main_local_ranges:
    DestinationIp|cidr:
      - '127.0.0.0/8'
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '::1/128'
      - 'fc00::/7'
  condition: selection and not 1 of filter_main_*
`)
	cases := []struct {
		name            string
		initiated, port string
		ip              string // empty: the event has no DestinationIp field
		wantAlert       bool
	}{
		{"public IPv4, listed port", "true", "4444", "8.8.8.8", true},
		{"second listed port", "true", "8531", "8.8.8.8", true},
		{"private 10/8", "true", "4444", "10.1.1.1", false},
		{"loopback", "true", "4444", "127.0.0.1", false},
		{"last address of 172.16/12", "true", "4444", "172.31.255.255", false},
		{"first address after 172.16/12", "true", "4444", "172.32.0.1", true},
		{"public IPv6", "true", "4444", "2606:4700::1111", true},
		{"IPv6 loopback", "true", "4444", "::1", false},
		{"IPv6 unique local", "true", "4444", "fd00::5", false},
		{"unlisted port", "true", "80", "8.8.8.8", false},
		{"inbound connection", "false", "4444", "8.8.8.8", false},
		{"no DestinationIp field", "true", "4444", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			logger := log.New()
			logger.SetOutput(&out)
			logger.SetFormatter(&log.JSONFormatter{DisableTimestamp: true, DisableHTMLEscape: true})
			consumer := New(Config{Logger: logger, MinLevel: "info"})
			if err := consumer.InitializeWithRules([]string{ruleDir}); err != nil {
				t.Fatalf("InitializeWithRules() error = %v", err)
			}
			fields := enrichment.DataFieldsMap{
				"Initiated":       enrichment.NewStringValue(c.initiated),
				"DestinationPort": enrichment.NewStringValue(c.port),
			}
			if c.ip != "" {
				fields["DestinationIp"] = enrichment.NewStringValue(c.ip)
			}
			if err := consumer.HandleEvent(&testEvent{ts: time.Unix(1700000000, 0).UTC(), fields: fields}); err != nil {
				t.Fatalf("HandleEvent() error = %v", err)
			}
			if got := bytes.Contains(out.Bytes(), []byte("Callback Port To Public Address")); got != c.wantAlert {
				t.Fatalf("alert = %v, want %v (log: %s)", got, c.wantAlert, out.String())
			}
		})
	}
}
