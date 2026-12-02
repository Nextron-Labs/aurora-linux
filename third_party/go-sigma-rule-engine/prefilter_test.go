// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for the literal prefilter: LiteralSet, globLiterals and
// Tree.RequiredAtoms. The generated tests compare against the matchers
// themselves: LiteralSet must find exactly what indexToken (the search the
// |contains and keyword matchers use) finds, and every rule that matches an
// event must have its required atoms in that event.

package sigma

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

// Pieces for generated values: ASCII letters in both cases, separators,
// whitespace, non-ASCII look-alikes (Kelvin sign, long s), a NUL and bytes
// that are not valid UTF-8.
var prefilterAlphabet = []string{
	"a", "A", "b", "B", "c", "ab", "BA", "k", "K", "s", "S", "/", "-", ".", " ", "  ", "\t", "\n",
	"é", "É", "\u212a", "\u017f", "0", "\x00", "\xff", "\xe4\xb8", "\ufffd", "x", "X",
}

func randomPiece(rng *rand.Rand, alphabet []string, maxParts int) string {
	var b strings.Builder
	for n := rng.Intn(maxParts + 1); n > 0; n-- {
		b.WriteString(alphabet[rng.Intn(len(alphabet))])
	}
	return b.String()
}

// flipCase upper-cases ASCII letters of s at random.
func flipCase(rng *rand.Rand, s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' && rng.Intn(2) == 0 {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

func hasBit(found []uint64, i int) bool { return found[i/64]&(1<<(uint(i)%64)) != 0 }

func TestLiteralSetAgreesWithMatcherSearch(t *testing.T) {
	rng := rand.New(rand.NewSource(20261202))
	var pairs, hits int
	for round := 0; round < 600; round++ {
		var lits []string
		for n := 1 + rng.Intn(12); len(lits) < n; {
			var l string
			switch {
			case len(lits) > 0 && rng.Intn(4) == 0:
				// a prefix, suffix or copy of another literal
				o := lits[rng.Intn(len(lits))]
				i, j := rng.Intn(len(o)), rng.Intn(len(o))
				if i > j {
					i, j = j, i
				}
				l = o[i : j+1]
			default:
				l = randomPiece(rng, prefilterAlphabet, 5)
			}
			if l = asciiLower(l); l != "" {
				lits = append(lits, l)
			}
		}
		set, err := NewLiteralSet(lits)
		if err != nil {
			t.Fatalf("NewLiteralSet(%q): %v", lits, err)
		}
		for j := 0; j < 40; j++ {
			text := randomPiece(rng, prefilterAlphabet, 14)
			if rng.Intn(2) == 0 {
				// embed a literal, with ASCII or Unicode case changes
				l := lits[rng.Intn(len(lits))]
				switch rng.Intn(3) {
				case 0:
					l = flipCase(rng, l)
				case 1:
					l = strings.ToUpper(l)
				}
				text = randomPiece(rng, prefilterAlphabet, 4) + l + randomPiece(rng, prefilterAlphabet, 4)
			}
			found := make([]uint64, set.Words())
			set.Scan(text, found)
			for i, l := range lits {
				pairs++
				want := indexToken(text, l, true) >= 0
				if want {
					hits++
				}
				if got := hasBit(found, i); got != want {
					t.Fatalf("literal %q in %q: LiteralSet says %v, the matcher search says %v (literals %q)",
						l, text, got, want, lits)
				}
			}
		}
	}
	if hits < pairs/10 {
		t.Fatalf("only %d of %d (literal, text) pairs were hits: the test does not exercise matches", hits, pairs)
	}
	t.Logf("compared %d (literal, text) pairs, %d hits", pairs, hits)
}

func TestLiteralSetScanAddsToFound(t *testing.T) {
	set, err := NewLiteralSet([]string{"abc", "x"})
	if err != nil {
		t.Fatal(err)
	}
	found := make([]uint64, set.Words())
	set.Scan("..ABC..", found)
	set.Scan("x", found)
	if !hasBit(found, 0) || !hasBit(found, 1) {
		t.Fatalf("found = %b, want both literals", found[0])
	}
}

func TestNewLiteralSetRejects(t *testing.T) {
	if _, err := NewLiteralSet([]string{"a", ""}); err == nil {
		t.Error("an empty literal must be rejected")
	}
	if _, err := NewLiteralSet([]string{"Abc"}); err == nil {
		t.Error("a literal with upper-case letters must be rejected")
	}
	const alpha = "0123456789abcdefghijklmnopqrstuvwxyz!#$%&()+,./:;<=>@^_`|~-[]{}"
	var big strings.Builder
	for i := 0; LiteralSetEntries(big.Len(), len(alpha)) <= MaxLiteralSetEntries; i++ {
		big.WriteByte(alpha[i%len(alpha)])
	}
	if _, err := NewLiteralSet([]string{big.String()}); err == nil {
		t.Errorf("a literal of %d bytes must be rejected as too large", big.Len())
	}
}

func TestGlobLiterals(t *testing.T) {
	for _, c := range []struct {
		glob string
		want []string
	}{
		{"*foo*", []string{"foo"}},
		{"foo", []string{"foo"}},
		{"a?b*c", []string{"a", "b", "c"}},
		{"**a**", []string{"a"}},
		{`*() \{ :;\};*`, []string{"() { :;};"}},
		{`a\*b`, []string{"a*b"}},
		{`a\\*b`, []string{`a\`, "b"}},
		{`a\`, []string{"a"}},
		{"x}y,z]", []string{"x}y,z]"}},
		{"a[bc]d", nil},
		{"a{b,c}d", nil},
		{"a\x00b", nil},
		{"a\xffb", nil},
		{"a\ufffdb", nil},
		{"*", nil},
		{"", nil},
	} {
		got := globLiterals(c.glob)
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", c.want) {
			t.Errorf("globLiterals(%q) = %q, want %q", c.glob, got, c.want)
		}
	}
}

// Every value a glob pattern matches contains each of its literals (except, if
// whitespace is collapsed, those with whitespace, which RequiredAtoms leaves
// out). Checked against the glob engine on generated values.
func TestGlobLiteralsOccurInEveryMatch(t *testing.T) {
	rng := rand.New(rand.NewSource(20261203))
	patternAlphabet := []string{"a", "A", "b", "é", "\u212a", " ", "  ", "\t", "*", "?", `\`, `\*`, `\\`, "[", "]", "{", "}", ",", "/", "x"}
	var globs, matched int
	for round := 0; round < 4000; round++ {
		pattern := randomPiece(rng, patternAlphabet, 7)
		mod := TextPatternContains
		if rng.Intn(2) == 0 {
			mod, pattern = TextPatternNone, pattern+"*"
		}
		lower, noCollapseWS := rng.Intn(2) == 0, rng.Intn(2) == 0
		m, err := NewStringMatcher(mod, lower, false, noCollapseWS, pattern)
		if err != nil {
			continue // the glob engine rejects some generated patterns
		}
		g, ok := m.(GlobPattern)
		if !ok {
			continue
		}
		globs++
		// Values built from the pattern match often: wildcards replaced,
		// escapes dropped, case changed.
		r := strings.NewReplacer(`\`, "", "*", "zz", "?", "q")
		inputs := []string{r.Replace(pattern), strings.ToUpper(r.Replace(pattern)), "x" + r.Replace(pattern) + "y"}
		for j := 0; j < 20; j++ {
			inputs = append(inputs, randomPiece(rng, prefilterAlphabet, 8))
		}
		for _, in := range inputs {
			if !g.StringMatch(in) {
				continue
			}
			matched++
			for _, lit := range g.literals {
				if !noCollapseWS && strings.ContainsAny(lit, collapsedSpace) {
					continue
				}
				if indexToken(in, asciiLower(lit), true) < 0 {
					t.Fatalf("glob %q (from %q, lower=%v, noCollapseWS=%v) matches %q, which lacks its literal %q",
						pattern, pattern, lower, noCollapseWS, in, lit)
				}
			}
		}
	}
	if globs < 500 || matched < 500 {
		t.Fatalf("%d glob matchers, %d matches: the test does not exercise globs", globs, matched)
	}
	t.Logf("%d glob matchers, %d matching values checked", globs, matched)
}

func mustTreeWS(t *testing.T, src string, noCollapseWS bool) *Tree {
	t.Helper()
	var rule Rule
	if err := yaml.Unmarshal([]byte(src), &rule); err != nil {
		t.Fatal(err)
	}
	tree, err := NewTree(RuleHandle{Rule: rule, NoCollapseWS: noCollapseWS})
	if err != nil {
		t.Fatalf("rule did not load: %v\n%s", err, src)
	}
	return tree
}

func TestRequiredAtoms(t *testing.T) {
	for _, c := range []struct {
		name         string
		detection    string // under "detection:", two-space indented
		noCollapseWS bool
		want         string
	}{
		{"keywords", "  keywords:\n    - Wget\n    - 'curl -O'\n  condition: keywords", true,
			`(keywords:"curl -o" | keywords:"wget")`},
		{"keywords, whitespace collapsed", "  keywords:\n    - wget\n    - 'curl -O'\n  condition: keywords", false,
			""},
		{"keywords all", "  keywords:\n    '|all':\n      - alpha\n      - beta\n  condition: keywords", true,
			`(keywords:"alpha") & (keywords:"beta")`},
		{"selection", "  sel:\n    Image|endswith: /Bash\n    CommandLine|contains:\n      - ' -c '\n      - ' -i '\n  condition: sel", true,
			`(CommandLine:" -c " | CommandLine:" -i ") & (Image:"/bash")`},
		{"contains all, cased, startswith, equals", "  sel:\n    CommandLine|contains|all:\n      - A\n      - B\n    Image|cased: /X\n    User|startswith: Root\n  condition: sel", true,
			`(CommandLine:"a") & (CommandLine:"b") & (Image:"/x") & (User:"root")`},
		{"wildcards", "  sel:\n    Image: '/tmp/*.sh'\n  condition: sel", true,
			`(Image:".sh") & (Image:"/tmp/")`},
		{"glob", "  sel:\n    CommandLine|contains: 'a?b{c}'\n  condition: sel", true,
			`(CommandLine:"a") & (CommandLine:"b{c}")`},
		{"regex, cidr and numbers add nothing", "  sel:\n    CommandLine|re: 'x.*y'\n    DestinationIp|cidr: 10.0.0.0/8\n    DestinationPort: 4444\n  condition: sel", true,
			""},
		{"not adds nothing", "  sel:\n    Image|endswith: /sh\n  filter:\n    User: root\n  condition: sel and not filter", true,
			`(Image:"/sh")`},
		{"only a not", "  filter:\n    User: root\n  condition: not filter", true,
			""},
		{"or", "  a:\n    Image|endswith: /sh\n  b:\n    - wget\n  condition: a or b", true,
			`(Image:"/sh" | keywords:"wget")`},
		{"or with an unconstrained side", "  a:\n    Image|endswith: /sh\n  b:\n    CommandLine|re: x\n  condition: a or b", true,
			""},
		{"1 of", "  sel_a:\n    Image|endswith: /sh\n  sel_b:\n    Image|endswith: /zsh\n  condition: 1 of sel_*", true,
			`(Image:"/sh" | Image:"/zsh")`},
		{"all of", "  sel_a:\n    Image|endswith: /sh\n  sel_b:\n    CommandLine|contains: -c\n  condition: all of sel_*", true,
			`(CommandLine:"-c") & (Image:"/sh")`},
		{"empty value", "  sel:\n    CommandLine|contains: ''\n  condition: sel", true,
			""},
		{"integer keywords", "  keywords:\n    - 0\n    - 6\n  condition: keywords", true,
			`(keywords:"0" | keywords:"6")`},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := mustTreeWS(t, "title: t\ndetection:\n"+c.detection+"\n", c.noCollapseWS)
			req := tree.RequiredAtoms()
			// Clause order follows map iteration; compare sorted clauses.
			got := sortedRequirement(req)
			if got != c.want {
				t.Fatalf("RequiredAtoms = %s, want %s", got, c.want)
			}
		})
	}
}

func sortedRequirement(r Requirement) string {
	parts := make([]string, 0, len(r))
	for _, c := range r {
		parts = append(parts, Requirement{c}.String())
	}
	sort.Strings(parts)
	return strings.Join(parts, " & ")
}

// holds reports whether every clause of r has an atom that occurs in e, found
// with the matchers' own search. A field whose value is not a string counts
// as containing everything.
func holds(r Requirement, e loadEvent) bool {
	for _, clause := range r {
		ok := false
		for _, a := range clause {
			if a.Keywords {
				kws, _ := e.Keywords()
				for _, v := range kws {
					if indexToken(v, a.Token, true) >= 0 {
						ok = true
					}
				}
			} else if v, present := e.Select(a.Field); present {
				s, isString := v.(string)
				if !isString || indexToken(s, a.Token, true) >= 0 {
					ok = true
				}
			}
			if ok {
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// The analysis must never drop a match: on generated rules and events, every
// rule that matches an event has its required atoms in that event.
func TestRequiredAtomsAreNecessary(t *testing.T) {
	rng := rand.New(rand.NewSource(20261204))
	values := []string{"bash", "/bin/sh", "-c", "wget", "a b", "a  b", "x*y", "*/tmp/*", "/tmp/*.sh", "a?c", "é", "\u212a",
		"(){:;};", `C:\x`, "0", "10", "A", "k"}
	fields := []string{"Image", "CommandLine", "User"}
	modifiers := []string{"", "|contains", "|startswith", "|endswith", "|contains|all", "|cased", "|contains|cased", "|re"}
	conditions := []string{"sel_a", "sel_a and sel_b", "sel_a or sel_b", "sel_a and not sel_b", "not sel_a",
		"1 of sel_*", "all of sel_*", "keywords", "keywords and sel_a", "sel_a or keywords", "(sel_a or sel_b) and not keywords"}
	yamlQuote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	selection := func() string {
		var b strings.Builder
		for _, f := range fields {
			if rng.Intn(2) == 0 {
				continue
			}
			mod := modifiers[rng.Intn(len(modifiers))]
			fmt.Fprintf(&b, "    %s%s:\n", f, mod)
			for n := 1 + rng.Intn(3); n > 0; n-- {
				v := values[rng.Intn(len(values))]
				if mod == "|re" {
					v = "^" + strings.NewReplacer("*", "", "?", "", "(", "", ")", "", "\\", "").Replace(v)
				}
				fmt.Fprintf(&b, "      - %s\n", yamlQuote(flipCase(rng, v)))
			}
		}
		if b.Len() == 0 {
			fmt.Fprintf(&b, "    Image|endswith: %s\n", yamlQuote(values[rng.Intn(len(values))]))
		}
		return b.String()
	}

	var rules, evals, hits, constrained int
	for round := 0; round < 1500; round++ {
		var d strings.Builder
		d.WriteString("  sel_a:\n" + selection() + "  sel_b:\n" + selection() + "  keywords:\n")
		for n := 1 + rng.Intn(3); n > 0; n-- {
			fmt.Fprintf(&d, "    - %s\n", yamlQuote(flipCase(rng, values[rng.Intn(len(values))])))
		}
		cond := conditions[rng.Intn(len(conditions))]
		src := "title: generated\ndetection:\n" + d.String() + "  condition: " + cond + "\n"
		noCollapseWS := rng.Intn(2) == 0
		var rule Rule
		if err := yaml.Unmarshal([]byte(src), &rule); err != nil {
			t.Fatal(err)
		}
		tree, err := NewTree(RuleHandle{Rule: rule, NoCollapseWS: noCollapseWS})
		if err != nil {
			continue // e.g. a generated regex that does not compile
		}
		rules++
		req := tree.RequiredAtoms()
		if len(req) > 0 {
			constrained++
		}
		for j := 0; j < 30; j++ {
			e := loadEvent{fields: map[string]interface{}{}}
			for _, f := range fields {
				if rng.Intn(5) == 0 {
					continue // absent field
				}
				var v strings.Builder
				for n := rng.Intn(3); n >= 0; n-- {
					if rng.Intn(3) == 0 {
						v.WriteString(randomPiece(rng, prefilterAlphabet, 2))
					}
					v.WriteString(flipCase(rng, values[rng.Intn(len(values))]))
				}
				e.fields[f] = v.String()
			}
			for _, v := range e.fields {
				e.kw = append(e.kw, v.(string))
			}
			evals++
			if !matches(t, tree, e) {
				continue
			}
			hits++
			if !holds(req, e) {
				t.Fatalf("rule matches but its required atoms %s are not all in the event\nevent: %q\nrule (noCollapseWS=%v):\n%s",
					req, e.fields, noCollapseWS, src)
			}
		}
	}
	if hits < 1000 || constrained < rules/2 {
		t.Fatalf("%d rules (%d with atoms), %d matches in %d evaluations: the test does not exercise the analysis",
			rules, constrained, hits, evals)
	}
	t.Logf("%d rules (%d with atoms), %d matches in %d evaluations", rules, constrained, hits, evals)
}
