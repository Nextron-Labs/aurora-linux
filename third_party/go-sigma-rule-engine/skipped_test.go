// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for Ruleset.Skipped, which names the rule files that did not load.

package sigma

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
