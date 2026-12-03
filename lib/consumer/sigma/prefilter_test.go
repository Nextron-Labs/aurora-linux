package sigma

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	engine "github.com/Nextron-Labs/aurora-linux/third_party/go-sigma-rule-engine"
	log "github.com/sirupsen/logrus"
)

// genEvent is an event with a chosen EventID and logsource services; its
// keyword values are all field values.
type genEvent struct {
	id       uint16
	services []string
	fields   enrichment.DataFieldsMap
}

func (e *genEvent) ID() provider.EventIdentifier {
	return provider.EventIdentifier{ProviderName: "test", EventID: e.id}
}
func (e *genEvent) Process() uint32                           { return 1 }
func (e *genEvent) Source() string                            { return "test" }
func (e *genEvent) Time() time.Time                           { return time.Unix(1700000000, 0).UTC() }
func (e *genEvent) Value(f string) enrichment.DataValue       { return e.fields.Value(f) }
func (e *genEvent) ForEach(fn func(key string, value string)) { e.fields.ForEach(fn) }
func (e *genEvent) Services() []string                        { return e.services }
func (e *genEvent) String() string {
	return fmt.Sprintf("id=%d services=%v fields=%q", e.id, e.services, e.fieldMap())
}
func (e *genEvent) fieldMap() map[string]string    { return fieldMap(e.fields) }
func (e *genKeywordEvent) KeywordValues() []string { return e.kw }
func (e *genKeywordEvent) String() string {
	return e.genEvent.String() + fmt.Sprintf(" keywords=%q", e.kw)
}
func fieldMap(f enrichment.DataFieldsMap) (m map[string]string) {
	m = map[string]string{}
	f.ForEach(func(k, v string) { m[k] = v })
	return
}

// genKeywordEvent has keyword values of its own, like a syslog line.
type genKeywordEvent struct {
	genEvent
	kw []string
}

func resultIDs(rs []engine.Result) string {
	ids := make([]string, 0, len(rs))
	for _, r := range rs {
		ids = append(ids, r.ID+" "+r.Title)
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}

// samePrefilterResults evaluates ev with and without the prefilter and fails
// if the results differ. It returns the number of matching rules and adds
// them to matched.
func samePrefilterResults(t *testing.T, c *SigmaConsumer, ev provider.Event, matched map[string]bool) int {
	t.Helper()
	with := c.evalRules(ev, c.prefilter)
	without := c.evalRules(ev, nil)
	if a, b := resultIDs(with), resultIDs(without); a != b {
		t.Fatalf("prefilter changed the result for %v\nwith prefilter:    %s\nwithout prefilter: %s", ev, a, b)
	}
	for _, r := range with {
		matched[r.ID] = true
	}
	return len(with)
}

func quietConsumer(t *testing.T, dirs []string, noCollapseWS bool, services []string) *SigmaConsumer {
	t.Helper()
	lg := log.New()
	lg.SetOutput(io.Discard)
	c := New(Config{Logger: lg, MinLevel: "info", NoCollapseWS: noCollapseWS, LogsourceServices: services})
	if err := c.InitializeWithRules(dirs); err != nil {
		t.Fatal(err)
	}
	return c
}

// prefilterPieces are building blocks for rule values and event values. The
// last ones (yamlUnsafePieces) cannot be written in a YAML rule and are only
// used in events.
var prefilterPieces = append([]string{
	"bash", "/bin/sh", " -c ", "wget ", "curl", "/dev/tcp/", "a b", "a  b", "x\ty", "/tmp/", ".sh", "(){:;};", `C:\x`,
	"0", "10", "é", "\u212a", "\u017f", "nc -e", "base64 -d", "chmod +x", "root",
}, yamlUnsafePieces...)

var yamlUnsafePieces = []string{"\xff", "\xe4\xb8", "\x00"}

func flipASCII(rng *rand.Rand, s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' && rng.Intn(2) == 0 {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

func yamlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// writeGeneratedRules writes n rules mixing keywords, selections with every
// string modifier, wildcards, regexes, numbers, "not", "or", "1 of" and
// "all of", with and without a logsource category or service.
func writeGeneratedRules(t *testing.T, dir string, rng *rand.Rand, n int) {
	t.Helper()
	fields := []string{"Image", "CommandLine", "ParentCommandLine", "User", "message"}
	modifiers := []string{"", "|contains", "|startswith", "|endswith", "|contains|all", "|cased", "|contains|cased", "|re"}
	conditions := []string{"sel_a", "sel_a and sel_b", "sel_a or sel_b", "sel_a and not sel_b", "not sel_a",
		"1 of sel_*", "all of sel_*", "keywords", "keywords and sel_a", "sel_a or keywords", "(sel_a or sel_b) and not keywords",
		"sel_a and num", "num or keywords"}
	logsources := []string{"  product: linux\n", "  product: linux\n  category: process_creation\n",
		"  product: linux\n  service: syslog\n", "  product: linux\n  category: file_event\n"}
	value := func(mod string) string {
		var v string
		for k := 1 + rng.Intn(2); k > 0; k-- {
			v += prefilterPieces[rng.Intn(len(prefilterPieces)-len(yamlUnsafePieces))]
		}
		if mod == "|re" {
			return "^" + strings.NewReplacer("(", "", ")", "", "{", "", "}", "", "\\", "", "+", "").Replace(v)
		}
		if rng.Intn(4) == 0 {
			v = "*" + v
		}
		return flipASCII(rng, v)
	}
	selection := func() string {
		var b strings.Builder
		for _, f := range fields {
			if rng.Intn(3) != 0 {
				continue
			}
			mod := modifiers[rng.Intn(len(modifiers))]
			fmt.Fprintf(&b, "    %s%s:\n", f, mod)
			for k := 1 + rng.Intn(3); k > 0; k-- {
				fmt.Fprintf(&b, "      - %s\n", yamlQuote(value(mod)))
			}
		}
		if b.Len() == 0 {
			fmt.Fprintf(&b, "    CommandLine|contains: %s\n", yamlQuote(value("|contains")))
		}
		return b.String()
	}
	for i := 0; i < n; i++ {
		var kw strings.Builder
		for k := 1 + rng.Intn(4); k > 0; k-- {
			fmt.Fprintf(&kw, "    - %s\n", yamlQuote(value("")))
		}
		body := fmt.Sprintf("title: generated %d\nid: 00000000-0000-0000-0003-%012d\nlevel: high\nlogsource:\n%sdetection:\n"+
			"  sel_a:\n%s  sel_b:\n%s  keywords:\n%s  num:\n    EventID: 1\n  condition: %s\n",
			i, i, logsources[rng.Intn(len(logsources))], selection(), selection(), kw.String(), conditions[rng.Intn(len(conditions))])
		writeRuleFile(t, dir, fmt.Sprintf("gen%d.yml", i), body)
	}
}

// generatedEvent builds an event whose values are made of the rule pieces,
// with case changes, noise, non-ASCII and invalid UTF-8 bytes, and sometimes
// a long padding in front, so that both matches and misses are common.
func generatedEvent(rng *rand.Rand, pieces []string) provider.Event {
	fields := enrichment.DataFieldsMap{}
	for _, f := range []string{"Image", "CommandLine", "ParentCommandLine", "User", "message"} {
		if rng.Intn(5) == 0 {
			continue
		}
		var v strings.Builder
		if rng.Intn(10) == 0 {
			v.WriteString(strings.Repeat("/opt/Lib/Pad-", 80)) // long value, the interesting part at the end
		}
		for k := rng.Intn(3); k >= 0; k-- {
			if rng.Intn(3) == 0 {
				v.WriteString(prefilterPieces[rng.Intn(len(prefilterPieces))])
			}
			p := pieces[rng.Intn(len(pieces))]
			switch rng.Intn(3) {
			case 0:
				p = flipASCII(rng, p)
			case 1:
				p = strings.ToUpper(p)
			}
			v.WriteString(p)
		}
		fields.AddField(f, v.String())
	}
	ids := []uint16{0, 1, 1, 11, 3}
	ev := genEvent{id: ids[rng.Intn(len(ids))], fields: fields}
	switch rng.Intn(4) {
	case 0:
		ev.services = []string{"syslog"}
		var kw []string
		if v := fields.Value("message"); v.Valid {
			kw = append(kw, v.String)
		}
		return &genKeywordEvent{genEvent: ev, kw: kw}
	case 1:
		ev.services = []string{"syslog"}
	}
	return &ev
}

func TestPrefilterGivesSameResultsOnGeneratedRules(t *testing.T) {
	rng := rand.New(rand.NewSource(20261205))
	for _, noCollapseWS := range []bool{true, false} {
		dir := t.TempDir()
		writeGeneratedRules(t, dir, rng, 150)
		c := quietConsumer(t, []string{dir}, noCollapseWS, []string{"syslog"})
		// With whitespace collapsing, literals with whitespace give no
		// condition, so fewer rules are prefiltered.
		if len(c.ruleset.Rules) < 100 || c.prefilter.ruleCount() < len(c.ruleset.Rules)/4 {
			t.Fatalf("%d rules loaded, %d prefiltered: the test does not exercise the prefilter",
				len(c.ruleset.Rules), c.prefilter.ruleCount())
		}
		pieces := append([]string{"*", "?", "zz"}, prefilterPieces...)
		matched := map[string]bool{}
		var events, matches int
		for i := 0; i < 500; i++ {
			matches += samePrefilterResults(t, c, generatedEvent(rng, pieces), matched)
			events++
		}
		if len(matched) < len(c.ruleset.Rules)/3 {
			t.Fatalf("only %d of %d rules matched at least once: the test does not exercise matching rules",
				len(matched), len(c.ruleset.Rules))
		}
		t.Logf("noCollapseWS=%v: %d rules (%d prefiltered), %d events, %d matches of %d distinct rules, same results",
			noCollapseWS, len(c.ruleset.Rules), c.prefilter.ruleCount(), events, matches, len(matched))
	}
}

// sigmaHQLinuxRules returns the SigmaHQ rules/linux folder and, if present,
// rules-emerging-threats next to it: AURORA_BENCH_RULES, else the parent of
// AURORA_SIGMA_AUDITD_RULES (set in CI), else ~/sigma/rules/linux.
func sigmaHQLinuxRules(tb testing.TB) []string {
	tb.Helper()
	dir := os.Getenv("AURORA_BENCH_RULES")
	if dir == "" {
		if auditd := os.Getenv("AURORA_SIGMA_AUDITD_RULES"); auditd != "" {
			dir = filepath.Dir(auditd)
		}
	}
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, "sigma", "rules", "linux")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		tb.Skipf("no SigmaHQ linux rules at %s (set AURORA_BENCH_RULES)", dir)
	}
	dirs := []string{dir}
	if et := filepath.Join(dir, "..", "..", "rules-emerging-threats"); dirExists(et) {
		dirs = append(dirs, et)
	}
	return dirs
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// The SigmaHQ rules with events built from their own literals: many rules
// match, many are skipped, and the results must be the same.
func TestPrefilterGivesSameResultsOnSigmaHQRules(t *testing.T) {
	dirs := sigmaHQLinuxRules(t)
	c := quietConsumer(t, dirs, true, []string{"auditd", "syslog", "sshd", "cron", "sudo", "auth", "clamav", "guacamole", "vsftpd"})
	type ruleAtoms struct {
		fields map[string][]string // field -> literals; "" = keywords
	}
	var rules []ruleAtoms
	var allLits []string
	for _, tree := range c.ruleset.Rules {
		ra := ruleAtoms{fields: map[string][]string{}}
		for _, clause := range tree.RequiredAtoms() {
			a := clause[0]
			f := a.Field
			if a.Keywords {
				f = ""
			}
			ra.fields[f] = append(ra.fields[f], a.Token)
			for _, a := range clause {
				allLits = append(allLits, a.Token)
			}
		}
		rules = append(rules, ra)
	}
	rng := rand.New(rand.NewSource(20261206))
	matched := map[string]bool{}
	var matches, events int
	for i := 0; i < 2000; i++ {
		ra := rules[rng.Intn(len(rules))]
		values := map[string]string{}
		single := rng.Intn(2) == 0 // one literal per field, so equals/startswith/endswith can match
		for f, lits := range ra.fields {
			if f == "" {
				f = []string{"CommandLine", "message", "proctitle", "Image"}[rng.Intn(4)]
			}
			for k, l := range lits {
				if (single && k > 0) || rng.Intn(10) == 0 {
					continue // with one left out: a near miss
				}
				switch rng.Intn(3) {
				case 0:
					l = strings.ToUpper(l)
				case 1:
					l = flipASCII(rng, l)
				}
				if !single && rng.Intn(4) == 0 {
					l += allLits[rng.Intn(len(allLits))]
				}
				values[f] += l
			}
		}
		fields := enrichment.DataFieldsMap{}
		for f, v := range values {
			if !single && rng.Intn(10) == 0 {
				v = strings.Repeat("/opt/Lib/Pad-", 400) + v
			}
			fields.AddField(f, v)
		}
		for _, ev := range []provider.Event{
			&genEvent{id: 0, fields: fields}, // not routed: every rule without a service
			&genEvent{id: 0, fields: fields, services: []string{"auditd", "syslog", "sshd", "cron", "sudo", "auth", "clamav", "guacamole", "vsftpd"}},
			&genKeywordEvent{genEvent: genEvent{id: 0, fields: fields, services: []string{"syslog", "sshd", "cron", "sudo", "auth"}}, kw: []string{values["message"]}},
		} {
			matches += samePrefilterResults(t, c, ev, matched)
			events++
		}
	}
	if len(matched) < len(c.ruleset.Rules)/3 {
		t.Fatalf("only %d of %d rules matched at least once: the test does not exercise matching rules",
			len(matched), len(c.ruleset.Rules))
	}
	t.Logf("%v: %d rules (%d prefiltered), %d events, %d matches of %d distinct rules, same results",
		dirs, len(c.ruleset.Rules), c.prefilter.ruleCount(), events, matches, len(matched))
}

// A literal at the end of a very long value is found: nothing caps the number
// of bytes scanned.
func TestPrefilterFindsLiteralAtTheEndOfALongValue(t *testing.T) {
	c, out := loadCaseTestRule(t, "  keywords:\n    - 'tail-marker-kw'\n  sel:\n    CommandLine|contains: 'TAIL-MARKER-SEL'\n  condition: keywords and sel\n")
	if c.prefilter.ruleCount() != 1 {
		t.Fatalf("rule is not prefiltered")
	}
	pad := strings.Repeat("/opt/Gradle/caches/Library-Core.jar:", 2000) // 70 KB
	ev := caseTestEvent(map[string]string{"CommandLine": pad + " tail-marker-sel", "ParentCommandLine": pad + " Tail-Marker-KW"})
	if err := c.HandleEvent(ev); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out.Bytes(), []byte("Sigma match")) {
		t.Fatalf("no match for literals at the end of %d-byte values", len(pad)+16)
	}
	out.Reset()
	ev = caseTestEvent(map[string]string{"CommandLine": pad + " tail-marker-sel", "ParentCommandLine": pad + " Tail-Marker"})
	if err := c.HandleEvent(ev); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("matched without the keyword: %s", out.String())
	}
}

// Rules whose literals do not fit the automaton are evaluated for every event
// and still match; the other rules stay prefiltered.
func TestPrefilterBudgetLeavesLargeRulesUnfiltered(t *testing.T) {
	dir := t.TempDir()
	rng := rand.New(rand.NewSource(20261207))
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789-_./:@"
	var kw strings.Builder
	total := 0
	for engine.LiteralSetEntries(total, len(alpha)) <= engine.MaxLiteralSetEntries {
		b := make([]byte, 40)
		for i := range b {
			b[i] = alpha[rng.Intn(len(alpha))]
		}
		fmt.Fprintf(&kw, "    - '%s'\n", b)
		total += len(b)
	}
	writeRuleFile(t, dir, "big.yml", "title: Big\nid: 00000000-0000-0000-0004-000000000001\nlevel: high\nlogsource:\n  product: linux\n"+
		"detection:\n  keywords:\n    - 'needle-in-a-big-rule'\n"+kw.String()+"  condition: keywords\n")
	writeRuleFile(t, dir, "small.yml", "title: Small\nid: 00000000-0000-0000-0004-000000000002\nlevel: high\nlogsource:\n  product: linux\n"+
		"detection:\n  keywords:\n    - 'small-needle'\n  condition: keywords\n")
	c := quietConsumer(t, []string{dir}, true, nil)
	if c.prefilter == nil || c.prefilter.ruleCount() != 1 {
		t.Fatalf("want only the small rule prefiltered, got %d", c.prefilter.ruleCount())
	}
	ev := &genEvent{fields: enrichment.DataFieldsMap{}}
	ev.fields.AddField("CommandLine", "x NEEDLE-IN-A-BIG-RULE small-needle")
	if got := resultIDs(c.evalRules(ev, c.prefilter)); !strings.Contains(got, "Big") || !strings.Contains(got, "Small") {
		t.Fatalf("results = %s, want Big and Small", got)
	}
}

func TestCheapestClausesKeepsTheCheapOnes(t *testing.T) {
	atom := func(tok string) engine.Atom { return engine.Atom{Field: "CommandLine", Token: tok} }
	big := make([]engine.Atom, 0, 100)
	for i := 0; i < 100; i++ {
		big = append(big, atom(fmt.Sprintf("package-%03d@1.0.0", i)))
	}
	req := engine.Requirement{big, {atom("install"), atom(" i ")}, {{Field: "Image", Token: "/node"}}}
	got, size := cheapestClauses(req)
	if len(got) != 2 || got[0][0].Token != "/node" || got[1][0].Token != "install" || size != 5+7+3 {
		t.Fatalf("cheapestClauses = %v (%d bytes), want /node and install|' i '", got, size)
	}
	if got, _ := cheapestClauses(engine.Requirement{big}); len(got) != 1 {
		t.Fatalf("the cheapest clause must be kept however large: %v", got)
	}
	if got, _ := cheapestClauses(nil); got != nil {
		t.Fatalf("cheapestClauses(nil) = %v", got)
	}
}
