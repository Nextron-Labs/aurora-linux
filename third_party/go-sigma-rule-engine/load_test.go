// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for rule constructs that upstream could not load: "|all" keyword maps,
// integer keywords, "selection_*" keyword lists, "---" inside a rule and the
// |cidr modifier. Each case checks that the rule loads and matches correctly.

package sigma

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v2"
)

// loadEvent is an event with several keywords and fields.
type loadEvent struct {
	kw     []string
	fields map[string]interface{}
}

func (e loadEvent) Keywords() ([]string, bool) { return e.kw, e.kw != nil }

func (e loadEvent) Select(k string) (interface{}, bool) {
	v, ok := e.fields[k]
	return v, ok
}

func mustTree(t *testing.T, src string) *Tree {
	t.Helper()
	var rule Rule
	if err := yaml.Unmarshal([]byte(src), &rule); err != nil {
		t.Fatal(err)
	}
	tree, err := NewTree(RuleHandle{Rule: rule})
	if err != nil {
		t.Fatalf("rule did not load: %v\n%s", err, src)
	}
	return tree
}

func matches(t *testing.T, tree *Tree, e Event) bool {
	t.Helper()
	_, ok := tree.Eval(e)
	return ok
}

func TestKeywordAllMapLoadsAndMatches(t *testing.T) {
	tree := mustTree(t, `
title: all keywords
detection:
  keywords:
    '|all':
      - alpha
      - beta
  condition: keywords
`)
	for _, c := range []struct {
		kw   []string
		want bool
	}{
		{[]string{"xx alpha yy", "beta"}, true},
		{[]string{"ALPHA and Beta in one"}, true}, // case-insensitive, spread over one message
		{[]string{"only alpha"}, false},
		{[]string{"only beta"}, false},
		{[]string{"nothing"}, false},
	} {
		if got := matches(t, tree, loadEvent{kw: c.kw}); got != c.want {
			t.Errorf("keywords %q: got %v, want %v", c.kw, got, c.want)
		}
	}
}

func TestIntegerKeywordsMatchWholeValue(t *testing.T) {
	tree := mustTree(t, `
title: integer keywords
detection:
  keywords:
    - 0
    - 6
  condition: keywords
`)
	for _, c := range []struct {
		kw   []string
		want bool
	}{
		{[]string{"0"}, true},
		{[]string{"6"}, true},
		{[]string{"10"}, false}, // a substring match would hit this
		{[]string{"init 0"}, false},
		{[]string{"7"}, false},
	} {
		if got := matches(t, tree, loadEvent{kw: c.kw}); got != c.want {
			t.Errorf("keywords %q: got %v, want %v", c.kw, got, c.want)
		}
	}
}

func TestSelectionKeywordListsLoadAndMatch(t *testing.T) {
	tree := mustTree(t, `
title: keyword lists named selection_*
detection:
  selection_one:
    - first
    - 1st
  selection_two:
    - second
  condition: all of selection_*
`)
	for _, c := range []struct {
		kw   []string
		want bool
	}{
		{[]string{"first and second"}, true},
		{[]string{"1st", "second"}, true},
		{[]string{"first only"}, false},
		{[]string{"second only"}, false},
	} {
		if got := matches(t, tree, loadEvent{kw: c.kw}); got != c.want {
			t.Errorf("keywords %q: got %v, want %v", c.kw, got, c.want)
		}
	}
}

func TestCIDRModifier(t *testing.T) {
	tree := mustTree(t, `
title: cidr
detection:
  selection:
    DestinationIp|cidr:
      - 10.0.0.0/8
      - 2001:db8::/32
  condition: selection
`)
	for _, c := range []struct {
		ip   string
		want bool
	}{
		{"10.1.2.3", true},
		{"11.1.2.3", false},
		{"::ffff:10.1.2.3", true}, // IPv4-mapped IPv6
		{"2001:db8::1", true},
		{"2001:db9::1", false},
		{"not-an-ip", false},
		{"", false},
	} {
		e := loadEvent{fields: map[string]interface{}{"DestinationIp": c.ip}}
		if got := matches(t, tree, e); got != c.want {
			t.Errorf("ip %q: got %v, want %v", c.ip, got, c.want)
		}
	}
	var rule Rule
	if err := yaml.Unmarshal([]byte("title: x\ndetection:\n  selection:\n    F|cidr: not-a-prefix\n  condition: selection\n"), &rule); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTree(RuleHandle{Rule: rule}); err == nil {
		t.Error("an invalid CIDR must be rejected when the rule loads")
	}
}

func TestDocumentSeparatorInsideRuleIsNotMultipart(t *testing.T) {
	cases := []struct {
		name      string
		src       string
		multipart bool
	}{
		{"dashes in a URL", "title: x\nreferences:\n  - https://example.com/a---b\ndetection:\n  selection:\n    F: v\n  condition: selection\n", false},
		{"dashes in a block scalar", "title: x\ndescription: |\n  text\n  ---\n  more\ndetection:\n  selection:\n    F: v\n  condition: selection\n", false},
		{"leading document marker", "---\ntitle: x\ndetection:\n  selection:\n    F: v\n  condition: selection\n", false},
		{"two documents", "title: x\ndetection:\n  selection:\n    F: v\n  condition: selection\n---\naction: global\n", true},
	}
	for _, c := range cases {
		if got := yamlDocumentCount([]byte(c.src)) > 1; got != c.multipart {
			t.Errorf("%s: multipart = %v, want %v", c.name, got, c.multipart)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "r.yml"), []byte(c.src), 0o644); err != nil {
			t.Fatal(err)
		}
		files, err := NewRuleFileList([]string{dir})
		if err != nil {
			t.Fatal(err)
		}
		rules, err := NewRuleList(files, true, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) != 1 || rules[0].Multipart != c.multipart {
			t.Errorf("%s: NewRuleList multipart flag wrong: %+v", c.name, rules)
		}
	}
}
