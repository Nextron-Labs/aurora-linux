// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for Ruleset.Skipped, which names the rule files that did not load.

package sigma

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

const skippedRuleTmpl = "title: T\nid: 11111111-1111-1111-1111-111111111111\nlogsource:\n  product: linux\ndetection:\n  sel:\n    Image: /x\n  condition: %s\n"

func writeSkippedFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSkippedNamesEveryRuleThatDidNotLoad(t *testing.T) {
	dir := writeSkippedFixture(t, map[string]string{
		"a_ok.yml":      fmt.Sprintf(skippedRuleTmpl, "sel"),
		"b_missing.yml": fmt.Sprintf(skippedRuleTmpl, "sel and nothere"),
		"c_agg.yml":     fmt.Sprintf(skippedRuleTmpl, "sel | count() > 3"),
		"d_badyaml.yml": "title: x\ndetection: [unclosed\n  - a: b\n",
		"e_multi.yml":   fmt.Sprintf(skippedRuleTmpl, "sel") + "---\naction: global\n",
		"f_nodet.yml":   "title: T2\nid: 22222222-2222-2222-2222-222222222222\nlogsource:\n  product: linux\n",
	})
	rs, err := NewRuleset(Config{Directory: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Total != 6 || rs.Ok != 1 || rs.Failed != 3 || rs.Unsupported != 2 {
		t.Fatalf("counts total=%d ok=%d failed=%d unsupported=%d, want 6/1/3/2", rs.Total, rs.Ok, rs.Failed, rs.Unsupported)
	}
	if len(rs.Skipped) != rs.Failed+rs.Unsupported {
		t.Fatalf("Skipped has %d entries, want %d", len(rs.Skipped), rs.Failed+rs.Unsupported)
	}

	want := []struct {
		file        string
		unsupported bool
		id, title   string
		reason      string
	}{
		{"b_missing.yml", false, "11111111-1111-1111-1111-111111111111", "T", "missing condition identifier nothere"},
		{"c_agg.yml", true, "11111111-1111-1111-1111-111111111111", "T", "aggregation not supported"},
		{"d_badyaml.yml", false, "", "", "invalid YAML:"},
		{"e_multi.yml", true, "11111111-1111-1111-1111-111111111111", "T", "multi-document YAML is not supported"},
		{"f_nodet.yml", false, "22222222-2222-2222-2222-222222222222", "T2", "missing detection field"},
	}
	for i, w := range want {
		got := rs.Skipped[i] // sorted by path
		if filepath.Base(got.Path) != w.file {
			t.Fatalf("entry %d is %s, want %s (Skipped is sorted by path)", i, filepath.Base(got.Path), w.file)
		}
		if got.Unsupported != w.unsupported || got.ID != w.id || got.Title != w.title {
			t.Errorf("%s: unsupported=%v id=%q title=%q, want %v %q %q", w.file, got.Unsupported, got.ID, got.Title, w.unsupported, w.id, w.title)
		}
		if !strings.Contains(got.Reason, w.reason) {
			t.Errorf("%s: reason %q does not contain %q", w.file, got.Reason, w.reason)
		}
		if strings.Contains(got.Reason, "\n") {
			t.Errorf("%s: reason must be a single line: %q", w.file, got.Reason)
		}
	}

	unsupported := 0
	for _, s := range rs.Skipped {
		if s.Unsupported {
			unsupported++
		}
	}
	if unsupported != rs.Unsupported {
		t.Errorf("%d skipped rules are flagged unsupported, Ruleset.Unsupported is %d", unsupported, rs.Unsupported)
	}
}

// Each broken rule sits next to a valid one. It must be skipped with its path
// and a reason, counted as failed, and must not stop the valid rule from
// loading. Before the fix the first four panicked (a nil pointer in an error
// message or in reflection) and the last two returned no rules at all.
func TestBrokenRuleFilesAreSkippedNotFatal(t *testing.T) {
	cases := []struct {
		name   string
		body   string // written to bad.yml unless setup is set
		setup  func(t *testing.T, dir string) string
		reason string
	}{
		{name: "empty selection",
			body:   "title: B\ndetection:\n  selection:\n  condition: selection\n",
			reason: "detection identifier selection is empty"},
		{name: "empty keywords",
			body:   "title: B\ndetection:\n  keywords:\n  condition: keywords\n",
			reason: "detection identifier keywords is empty"},
		{name: "empty identifier under 1 of them",
			body:   "title: B\ndetection:\n  sel1:\n    Image: /x\n  sel2:\n  condition: 1 of them\n",
			reason: "detection identifier sel2 is empty"},
		{name: "empty list item under 1 of selection_*",
			body:   "title: B\ndetection:\n  selection_a:\n    - Image: /x\n    -\n  condition: 1 of selection_*\n",
			reason: "selection list has an empty item"},
		{name: "empty identifier under 1 of selection_*",
			body:   "title: B\ndetection:\n  selection_a:\n  condition: 1 of selection_*\n",
			reason: "detection identifier selection_a is empty"},
		{name: "all of them without identifiers",
			body:   "title: B\ndetection:\n  condition: all of them\n",
			reason: `condition uses "them" but the detection has no identifiers`},
		{name: "1 of them without identifiers",
			body:   "title: B\ndetection:\n  condition: 1 of them\n",
			reason: `condition uses "them" but the detection has no identifiers`},
		{name: "dangling symlink",
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, ".#rule.yml") // an editor lock file
				if err := os.Symlink(filepath.Join(dir, "gone"), p); err != nil {
					t.Fatal(err)
				}
				return p
			},
			reason: "cannot read file: no such file or directory"},
		{name: "symlink to a directory",
			setup: func(t *testing.T, dir string) string {
				p := filepath.Join(dir, "x.yml")
				if err := os.Symlink(t.TempDir(), p); err != nil {
					t.Fatal(err)
				}
				return p
			},
			reason: "cannot read file: is a directory"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeSkippedFixture(t, map[string]string{"ok.yml": fmt.Sprintf(skippedRuleTmpl, "sel")})
			bad := filepath.Join(dir, "bad.yml")
			if c.setup != nil {
				bad = c.setup(t, dir)
			} else if err := os.WriteFile(bad, []byte(c.body), 0o644); err != nil {
				t.Fatal(err)
			}
			rs, err := NewRuleset(Config{Directory: []string{dir}})
			if err != nil {
				t.Fatalf("NewRuleset: %v", err)
			}
			if rs.Total != 2 || rs.Ok != 1 || rs.Failed != 1 || rs.Unsupported != 0 {
				t.Fatalf("counts total=%d ok=%d failed=%d unsupported=%d, want 2/1/1/0", rs.Total, rs.Ok, rs.Failed, rs.Unsupported)
			}
			if len(rs.Skipped) != 1 || rs.Skipped[0].Path != bad || rs.Skipped[0].Unsupported {
				t.Fatalf("Skipped = %+v, want one failed entry for %s", rs.Skipped, bad)
			}
			if !strings.Contains(rs.Skipped[0].Reason, c.reason) {
				t.Errorf("reason %q does not contain %q", rs.Skipped[0].Reason, c.reason)
			}
		})
	}
}

// "all of them" over no identifiers was an empty conjunction, which matches
// every event.
func TestAllOfThemWithoutIdentifiersIsALoadError(t *testing.T) {
	var rule Rule
	if err := yaml.Unmarshal([]byte("title: x\ndetection:\n  condition: all of them\n"), &rule); err != nil {
		t.Fatal(err)
	}
	if tree, err := NewTree(RuleHandle{Rule: rule}); err == nil {
		_, matched := tree.Eval(loadEvent{kw: []string{"anything"}, fields: map[string]interface{}{"Image": "/x"}})
		t.Fatalf("rule loaded (matches any event: %v), want a load error", matched)
	}
}

// With FailOnYamlParse (skip=false) an unreadable file is still an error.
func TestUnreadableRuleFileFailsWithoutSkip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "dangling.yml")
	if err := os.Symlink(filepath.Join(dir, "gone"), p); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRuleList([]string{p}, false, false); err == nil || !strings.Contains(err.Error(), "dangling.yml") {
		t.Fatalf("NewRuleList(skip=false) = %v, want an error naming the file", err)
	}
}

// A directory below the root that cannot be listed or searched is reported and
// does not stop the other rules from loading. A directory that can be listed
// but not searched made filepath.Walk pass a nil FileInfo, which panicked.
func TestUnreadableDirectoriesAreSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := writeSkippedFixture(t, map[string]string{"ok.yml": fmt.Sprintf(skippedRuleTmpl, "sel")})
	mkdir := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "inner.yml"), []byte(fmt.Sprintf(skippedRuleTmpl, "sel")), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
		return p
	}
	unlistable := mkdir("unlistable", 0o000)
	unsearchable := mkdir("unsearchable", 0o644)

	rs, err := NewRuleset(Config{Directory: []string{dir}})
	if err != nil {
		t.Fatalf("NewRuleset: %v", err)
	}
	if rs.Total != 3 || rs.Ok != 1 || rs.Failed != 2 {
		t.Fatalf("counts total=%d ok=%d failed=%d, want 3/1/2", rs.Total, rs.Ok, rs.Failed)
	}
	want := map[string]string{
		unlistable:                               "cannot list directory: permission denied",
		filepath.Join(unsearchable, "inner.yml"): "cannot read file: permission denied",
	}
	if len(rs.Skipped) != len(want) {
		t.Fatalf("Skipped = %+v, want %d entries", rs.Skipped, len(want))
	}
	for _, s := range rs.Skipped {
		if w, ok := want[s.Path]; !ok || !strings.Contains(s.Reason, w) {
			t.Errorf("unexpected entry %+v (want reason %q)", s, w)
		}
	}

	// The root itself must be readable.
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o755) }()
	if _, err := NewRuleFileList([]string{dir}); err == nil {
		t.Error("an unreadable rule root must be an error")
	}
}

// A panic while building one rule's tree skips that rule, with its path, and
// the other rules still load.
func TestParserPanicSkipsOnlyThatRule(t *testing.T) {
	orig := buildTree
	t.Cleanup(func() { buildTree = orig })
	buildTree = func(r RuleHandle) (*Tree, error) {
		if filepath.Base(r.Path) == "boom.yml" {
			var m map[string]int
			m["x"] = 1 // nil map write: a runtime panic like a real parser bug
		}
		return orig(r)
	}
	dir := writeSkippedFixture(t, map[string]string{
		"ok.yml":   fmt.Sprintf(skippedRuleTmpl, "sel"),
		"boom.yml": fmt.Sprintf(skippedRuleTmpl, "sel"),
	})
	rs, err := NewRuleset(Config{Directory: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Ok != 1 || rs.Failed != 1 || len(rs.Skipped) != 1 {
		t.Fatalf("ok=%d failed=%d skipped=%+v, want 1/1 and boom.yml skipped", rs.Ok, rs.Failed, rs.Skipped)
	}
	sk := rs.Skipped[0]
	if filepath.Base(sk.Path) != "boom.yml" || !strings.Contains(sk.Reason, "internal error in the rule parser") ||
		sk.ID != "11111111-1111-1111-1111-111111111111" || strings.Contains(sk.Reason, "\n") {
		t.Fatalf("skipped entry %+v", sk)
	}
}

// The condition lexer runs in its own goroutine, out of reach of the recover
// above. A panic in it must reach the parser as an error.
func TestLexerPanicIsAParseError(t *testing.T) {
	for name, start := range map[string]stateFn{
		"first item": func(*lexer) stateFn { panic("boom") },
		"after an identifier": func(l *lexer) stateFn {
			l.position = len(l.input)
			l.emit(TokIdentifier)
			panic("boom")
		},
	} {
		l := &lexer{input: "sel", items: make(chan Item)}
		go l.run(start)
		p := &parser{lex: l, condition: "sel", sigma: Detection{"sel": map[interface{}]interface{}{"F": "v"}}}
		err := p.run()
		if err == nil || !strings.Contains(err.Error(), "internal error in the condition lexer: boom") {
			t.Errorf("%s: parser error = %v", name, err)
		}
	}
}

func TestSkippedIsEmptyWhenEveryRuleLoads(t *testing.T) {
	dir := writeSkippedFixture(t, map[string]string{"ok.yml": fmt.Sprintf(skippedRuleTmpl, "sel")})
	rs, err := NewRuleset(Config{Directory: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.Skipped) != 0 || rs.Failed != 0 || rs.Unsupported != 0 {
		t.Fatalf("skipped=%v failed=%d unsupported=%d, want none", rs.Skipped, rs.Failed, rs.Unsupported)
	}
}
