// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for ContainsPattern and StarPattern, the matchers that replace the glob
// engine for plain and "*"-only values.

package sigma

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/gobwas/glob"
)

// referenceGlob builds the matcher the glob engine gave before ContainsPattern
// and StarPattern existed, for a value that may appear anywhere (contains) or
// for a plain value with wildcards.
func referenceGlob(t testing.TB, contains bool, p string, lower, noCollapseWS bool) StringMatcher {
	t.Helper()
	p = handleWhitespace(p, noCollapseWS)
	p = escapeSigmaForGlob(p)
	if contains {
		p = "*" + p + "*"
	}
	if lower {
		p = asciiLower(p)
	}
	g, err := glob.Compile(p)
	if err != nil {
		t.Fatalf("reference glob for %q: %v", p, err)
	}
	return GlobPattern{Glob: &g, Lowercase: lower, NoCollapseWS: noCollapseWS}
}

func mustMatcher(t testing.TB, mod TextPatternModifier, lower, noCollapseWS bool, p string) StringMatcher {
	t.Helper()
	m, err := NewStringMatcher(mod, lower, false, noCollapseWS, p)
	if err != nil {
		t.Fatalf("NewStringMatcher(%q): %v", p, err)
	}
	return m
}

func TestMatcherTypeChosenForPattern(t *testing.T) {
	cases := []struct {
		name string
		mod  TextPatternModifier
		p    string
		want interface{}
	}{
		{"contains, plain", TextPatternContains, "/bin/sh", ContainsPattern{}},
		{"contains, non-ASCII", TextPatternContains, "café", ContainsPattern{}},
		{"contains, empty", TextPatternContains, "", ContainsPattern{}},
		{"contains, star", TextPatternContains, "a*b", StarPattern{}},
		{"contains, question mark", TextPatternContains, "a?b", GlobPattern{}},
		{"contains, bracket", TextPatternContains, "a[b]", GlobPattern{}},
		{"contains, brace", TextPatternContains, "a{b}", GlobPattern{}},
		{"contains, backslash escape", TextPatternContains, `a\*b`, GlobPattern{}},
		{"keyword, plain", TextPatternKeyword, "password", ContainsPattern{}},
		{"keyword, star", TextPatternKeyword, "pass*word", StarPattern{}},
		{"keyword, question mark", TextPatternKeyword, "pass?word", GlobPattern{}},
		{"equals, plain", TextPatternNone, "/bin/sh", ContentPattern{}},
		{"equals, star", TextPatternNone, "/tmp/*.sh", StarPattern{}},
		{"equals, question mark without a star is a plain value", TextPatternNone, "/tmp/?.sh", ContentPattern{}},
		{"equals, question mark with a star", TextPatternNone, "/tmp/?*.sh", GlobPattern{}},
		{"equals, bracket", TextPatternNone, "/tmp/[ab]*", GlobPattern{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := mustMatcher(t, c.mod, true, false, c.p)
			if reflect.TypeOf(got) != reflect.TypeOf(c.want) {
				t.Fatalf("%q gave %T, want %T", c.p, got, c.want)
			}
		})
	}
}

func TestContainsAndStarBehaviour(t *testing.T) {
	type tc struct {
		mod       TextPatternModifier
		pattern   string
		input     string
		want      bool
		lower     bool
		noCollWS  bool
		whyNotes  string
		ignoreRef bool
	}
	insensitive, cased := true, false
	cases := []tc{
		// contains, literal
		{TextPatternContains, "bash", "/usr/bin/bash -c x", true, insensitive, false, "", false},
		{TextPatternContains, "BASH", "/usr/bin/bash", true, insensitive, false, "folds ASCII", false},
		{TextPatternContains, "BASH", "/usr/bin/bash", false, cased, false, "|cased", false},
		{TextPatternContains, "bash", "/usr/bin/BASH", false, cased, false, "|cased", false},
		{TextPatternContains, "", "anything", true, insensitive, false, "empty value", false},
		{TextPatternContains, "", "", true, insensitive, false, "empty value, empty field", false},
		{TextPatternContains, "abc", "ab", false, insensitive, false, "field shorter than value", false},
		{TextPatternContains, "kill", "/bin/Kill", false, insensitive, false, "Kelvin sign is not k", false},
		{TextPatternContains, "s", "ſ", false, insensitive, false, "long s is not s", false},
		{TextPatternContains, "É", "xéx", false, insensitive, false, "no non-ASCII folding", false},
		{TextPatternContains, "é", "xéx", true, insensitive, false, "same non-ASCII bytes", false},
		// whitespace: a run collapses to one space unless |... noCollapseWS
		{TextPatternContains, "a b", "a   b", true, insensitive, false, "run of spaces collapses", false},
		{TextPatternContains, "a b", "a\t\nb", true, insensitive, false, "tab and newline collapse", false},
		{TextPatternContains, "a  b", "a b", true, insensitive, false, "run in the value collapses too", false},
		{TextPatternContains, "a b", "a   b", false, insensitive, true, "no collapsing", false},
		// contains with a star
		{TextPatternContains, "a*b", "xxaYYbxx", true, insensitive, false, "", false},
		{TextPatternContains, "a*b", "xxbYYaxx", false, insensitive, false, "order matters", false},
		// default values with stars
		{TextPatternNone, "a*b", "ab", true, insensitive, false, "star matches nothing", false},
		{TextPatternNone, "a*b", "aXXb", true, insensitive, false, "", false},
		{TextPatternNone, "a*b", "xab", false, insensitive, false, "anchored at the start", false},
		{TextPatternNone, "a*b", "abx", false, insensitive, false, "anchored at the end", false},
		{TextPatternNone, "*a", "xxA", true, insensitive, false, "suffix, folded", false},
		{TextPatternNone, "a*", "Axx", true, insensitive, false, "prefix, folded", false},
		{TextPatternNone, "*", "", true, insensitive, false, "matches the empty field", false},
		{TextPatternNone, "*", "anything", true, insensitive, false, "", false},
		{TextPatternNone, "**", "anything", true, insensitive, false, "", false},
		{TextPatternNone, "a**b", "aXb", true, insensitive, false, "stars collapse", false},
		{TextPatternNone, "*a*b*", "xaybz", true, insensitive, false, "", false},
		{TextPatternNone, "*a*b*", "xbyaz", false, insensitive, false, "order matters", false},
		{TextPatternNone, "ab*ba", "aba", false, insensitive, false, "prefix and suffix do not overlap", false},
		{TextPatternNone, "ab*ba", "abba", true, insensitive, false, "", false},
		{TextPatternNone, "ab*ba", "abXba", true, insensitive, false, "", false},
		{TextPatternNone, "a*a*a", "aa", false, insensitive, false, "needs three a", false},
		{TextPatternNone, "a*a*a", "aXaXa", true, insensitive, false, "", false},
		{TextPatternNone, "/tmp/*.sh", "/TMP/x/y.SH", true, insensitive, false, "", false},
		{TextPatternNone, "/tmp/*.sh", "/TMP/x/y.SH", false, cased, false, "|cased", false},
		{TextPatternNone, "a*b", "aKb", true, insensitive, false, "star spans any bytes", false},
		{TextPatternNone, "k*", "Kelvin", false, insensitive, false, "Kelvin sign is not k", false},
		{TextPatternNone, "a b*", "a   b c", true, insensitive, false, "whitespace collapses", false},
	}
	for _, c := range cases {
		name := fmt.Sprintf("%d %q on %q (%s)", c.mod, c.pattern, c.input, c.whyNotes)
		t.Run(name, func(t *testing.T) {
			m := mustMatcher(t, c.mod, c.lower, c.noCollWS, c.pattern)
			if got := m.StringMatch(c.input); got != c.want {
				t.Fatalf("%T.StringMatch(%q) = %v, want %v", m, c.input, got, c.want)
			}
		})
	}
}

// Values the glob engine cannot read are rejected when the rule loads, with or
// without the fast matchers: they must stay on the glob engine and keep failing.
func TestValuesTheGlobEngineRejectsStillFail(t *testing.T) {
	for _, p := range []string{"a\xffb", "a\ufffdb"} {
		if _, err := NewStringMatcher(TextPatternContains, true, false, false, p); err == nil {
			t.Errorf("contains %q must still be rejected", p)
		}
		if _, err := NewStringMatcher(TextPatternNone, true, false, false, p+"*"); err == nil {
			t.Errorf("%q must still be rejected", p+"*")
		}
	}
}

// starOracle is an independent, obviously correct matcher for a value whose only
// wildcard is "*": the classic dynamic-programming wildcard match on bytes. Both
// sides are normalised the way the matchers do it.
func starOracle(pattern, input string, lower, noCollapseWS bool) bool {
	pattern = handleWhitespace(pattern, noCollapseWS)
	input = handleWhitespace(input, noCollapseWS)
	if lower {
		pattern, input = asciiLower(pattern), asciiLower(input)
	}
	// ok[j] = pattern[:i] matches input[:j]
	ok := make([]bool, len(input)+1)
	ok[0] = true
	for i := 0; i < len(pattern); i++ {
		next := make([]bool, len(input)+1)
		if pattern[i] == '*' {
			seen := false
			for j := 0; j <= len(input); j++ {
				seen = seen || ok[j]
				next[j] = seen
			}
		} else {
			for j := 1; j <= len(input); j++ {
				next[j] = ok[j-1] && input[j-1] == pattern[i]
			}
		}
		ok = next
	}
	return ok[len(input)]
}

// The new matchers are checked two ways. They must always agree with an
// independent reference matcher. They must also agree with the glob engine they
// replace, except where the glob engine is wrong: gobwas/glob checks the prefix
// and the suffix of a pattern like "ab*ba" separately and does not stop them
// overlapping, so it says "ab*ba" matches "aba". Every such case is counted.
func TestFastMatchersAgreeWithReferenceAndGlobEngine(t *testing.T) {
	rng := rand.New(rand.NewSource(20261201))
	patternAlphabet := []string{"a", "A", "b", "B", "c", " ", "*", "*", "/", ".", "\u00e9", "\u212A", "\u017f", "k", "K", "s", "S", "\t"}
	inputAlphabet := []string{"a", "A", "b", "B", "c", " ", "  ", "/", ".", "\u00e9", "\u00c9", "\u212A", "\u017f", "k", "K", "s", "S", "\t", "\n", "\xff", "\xe4\xb8", "x", "ab", "ba"}
	build := func(alphabet []string, maxParts int) string {
		var b strings.Builder
		for n := rng.Intn(maxParts + 1); n > 0; n-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		return b.String()
	}

	var pairs, fast, globOvermatches int
	for i := 0; i < 3000; i++ {
		pattern := build(patternAlphabet, 7)
		inputs := make([]string, 0, 28)
		for j := 0; j < 24; j++ {
			inputs = append(inputs, build(inputAlphabet, 9))
		}
		// Make hits likely: inputs built from the pattern itself.
		inputs = append(inputs, pattern, "x"+pattern+"y", strings.ToUpper(pattern), strings.ReplaceAll(pattern, "*", "zz"))

		for _, contains := range []bool{true, false} {
			if !contains && !strings.Contains(pattern, "*") {
				continue // a plain equals value is ContentPattern, covered elsewhere
			}
			for _, lower := range []bool{true, false} {
				for _, noCollapseWS := range []bool{false, true} {
					mod := TextPatternNone
					if contains {
						mod = TextPatternContains
					}
					got, err := NewStringMatcher(mod, lower, false, noCollapseWS, pattern)
					if err != nil {
						t.Fatalf("NewStringMatcher(%q): %v", pattern, err)
					}
					switch got.(type) {
					case ContainsPattern, StarPattern:
						fast++
					default:
						t.Fatalf("%q gave %T, want a fast matcher", pattern, got)
					}
					ref := referenceGlob(t, contains, pattern, lower, noCollapseWS)
					oraclePattern := pattern
					if contains {
						oraclePattern = "*" + pattern + "*"
					}
					for _, in := range inputs {
						pairs++
						g, w, o := got.StringMatch(in), ref.StringMatch(in), starOracle(oraclePattern, in, lower, noCollapseWS)
						if g != o {
							t.Fatalf("%T for %q (contains=%v lower=%v noCollapseWS=%v) on %q: got %v, reference matcher says %v",
								got, pattern, contains, lower, noCollapseWS, in, g, o)
						}
						if g != w {
							if w && !g {
								globOvermatches++ // glob engine matched where the value cannot
								continue
							}
							t.Fatalf("%T for %q (contains=%v lower=%v noCollapseWS=%v) on %q: got %v, glob engine says %v",
								got, pattern, contains, lower, noCollapseWS, in, g, w)
						}
					}
				}
			}
		}
	}
	if fast < 10000 {
		t.Fatalf("only %d matchers were fast matchers: the test does not exercise them", fast)
	}
	t.Logf("compared %d (matcher, input) pairs over %d fast matchers; the glob engine over-matched %d times", pairs, fast, globOvermatches)
}

func TestStarPatternDoesNotOverlapPrefixAndSuffix(t *testing.T) {
	for _, c := range []struct {
		pattern, input string
		want           bool
	}{
		{"a*a", "a", false},
		{"a*a", "aa", true},
		{"ab*ba", "aba", false},
		{"ab*ba", "abba", true},
		{"/tmp/*/", "/tmp/", false},
		{"/tmp/*/", "/tmp//", true},
	} {
		m := mustMatcher(t, TextPatternNone, true, false, c.pattern)
		if _, ok := m.(StarPattern); !ok {
			t.Fatalf("%q gave %T, want StarPattern", c.pattern, m)
		}
		if got := m.StringMatch(c.input); got != c.want {
			t.Errorf("%q on %q = %v, want %v", c.pattern, c.input, got, c.want)
		}
	}
}

func TestFastMatchersWorkWithAllModifier(t *testing.T) {
	m, err := NewStringMatcher(TextPatternContains, true, true, false, "-c", "bash")
	if err != nil {
		t.Fatal(err)
	}
	if !m.StringMatch("/BIN/bash -c id") || m.StringMatch("/bin/bash id") || m.StringMatch("sh -c id") {
		t.Fatal("|contains|all must need every value")
	}
}

func BenchmarkContainsFastVsGlob(b *testing.B) {
	const input = "/usr/bin/python3 /opt/app/run.py --workers 4 --config /etc/app/config.yml --log-level debug --bind 0.0.0.0:8080"
	for _, tc := range []struct {
		name, pattern string
		contains      bool
	}{
		{"contains literal, hit", "--config", true},
		{"contains literal, miss", "--missing-flag", true},
		{"star pattern, hit", "/usr/*/python3*--workers*", false},
		{"star pattern, miss", "/usr/*/ruby*--workers*", false},
	} {
		mod := TextPatternNone
		if tc.contains {
			mod = TextPatternContains
		}
		fast := mustMatcher(b, mod, true, true, tc.pattern)
		ref := referenceGlob(b, tc.contains, tc.pattern, true, true)
		b.Run(tc.name+"/fast", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				fast.StringMatch(input)
			}
		})
		b.Run(tc.name+"/glob", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				ref.StringMatch(input)
			}
		})
	}
}
