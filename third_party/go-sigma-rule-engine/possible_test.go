// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Tests for Tree.Fields, Tree.CanMatch and Tree.MissingFields.

package sigma

import (
	"reflect"
	"sort"
	"testing"
)

func knownSet(fields ...string) func(string) bool {
	m := map[string]bool{}
	for _, f := range fields {
		m[f] = true
	}
	return func(f string) bool { return m[f] }
}

func TestFieldsCanMatchAndMissingFields(t *testing.T) {
	cases := []struct {
		name        string
		rule        string // detection block, 2-space indented under "detection:"
		known       []string
		wantFields  []string
		wantMatch   bool
		wantMissing []string
	}{
		{
			name:        "all fields known",
			rule:        "  sel:\n    Image|endswith: /sh\n    CommandLine|contains: -c\n  condition: sel",
			known:       []string{"Image", "CommandLine"},
			wantFields:  []string{"Image", "CommandLine"},
			wantMatch:   true,
			wantMissing: nil,
		},
		{
			name:        "one unknown field in a selection makes it impossible",
			rule:        "  sel:\n    Image|endswith: /sh\n    Hashes|contains: abc\n  condition: sel",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   false,
			wantMissing: []string{"Hashes"},
		},
		{
			name:        "numeric field",
			rule:        "  sel:\n    DestinationPort: 4444\n    Hashes: abc\n  condition: sel",
			known:       []string{"DestinationPort"},
			wantFields:  []string{"DestinationPort", "Hashes"},
			wantMatch:   false,
			wantMissing: []string{"Hashes"},
		},
		{
			name:        "and: one impossible side is enough",
			rule:        "  a:\n    Image: /x\n  b:\n    Hashes: abc\n  condition: a and b",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   false,
			wantMissing: []string{"Hashes"},
		},
		{
			name:        "or: one possible side is enough",
			rule:        "  a:\n    Image: /x\n  b:\n    Hashes: abc\n  condition: a or b",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   true,
			wantMissing: []string{"Hashes"}, // still missing, but the rule can match
		},
		{
			name:        "unknown field only in a negated filter does not matter",
			rule:        "  sel:\n    Image|endswith: /sh\n  filter:\n    Hashes|contains: abc\n  condition: sel and not filter",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   true,
			wantMissing: nil,
		},
		{
			name:        "negating an impossible branch is satisfiable",
			rule:        "  sel:\n    Hashes: abc\n  condition: not sel",
			known:       []string{"Image"},
			wantFields:  []string{"Hashes"},
			wantMatch:   true,
			wantMissing: nil,
		},
		{
			name:        "1 of selection_*",
			rule:        "  selection_a:\n    Image: /a\n  selection_b:\n    Hashes: abc\n  condition: 1 of selection_*",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   true,
			wantMissing: []string{"Hashes"},
		},
		{
			name:        "all of selection_*",
			rule:        "  selection_a:\n    Image: /a\n  selection_b:\n    Hashes: abc\n  condition: all of selection_*",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   false,
			wantMissing: []string{"Hashes"},
		},
		{
			name:        "a list of selections is an or",
			rule:        "  sel:\n    - Image: /a\n    - Hashes: abc\n  condition: sel",
			known:       []string{"Image"},
			wantFields:  []string{"Image", "Hashes"},
			wantMatch:   true,
			wantMissing: []string{"Hashes"},
		},
		{
			name:        "keywords have no fields and are always possible",
			rule:        "  keywords:\n    - bad\n  condition: keywords",
			known:       nil,
			wantFields:  nil,
			wantMatch:   true,
			wantMissing: nil,
		},
		{
			name:        "|all keyword map has no fields",
			rule:        "  keywords:\n    '|all':\n      - a\n      - b\n  condition: keywords",
			known:       nil,
			wantFields:  nil,
			wantMatch:   true,
			wantMissing: nil,
		},
		{
			name:        "missing fields are sorted and listed once",
			rule:        "  a:\n    Zeta: 1\n    Alpha: 2\n  b:\n    Alpha: 3\n  condition: a and b",
			known:       nil,
			wantFields:  []string{"Zeta", "Alpha"},
			wantMatch:   false,
			wantMissing: []string{"Alpha", "Zeta"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tree := mustTree(t, "title: T\nlogsource:\n  product: linux\ndetection:\n"+c.rule+"\n")
			known := knownSet(c.known...)
			// Fields() is sorted: selection keys come from a map, whose order is random.
			wantFields := append([]string(nil), c.wantFields...)
			sort.Strings(wantFields)
			if got := tree.Fields(); !reflect.DeepEqual(got, wantFields) {
				t.Errorf("Fields() = %v, want %v", got, wantFields)
			}
			if got := tree.CanMatch(known); got != c.wantMatch {
				t.Errorf("CanMatch() = %v, want %v", got, c.wantMatch)
			}
			if got := tree.MissingFields(known); !reflect.DeepEqual(got, c.wantMissing) {
				t.Errorf("MissingFields() = %v, want %v", got, c.wantMissing)
			}
		})
	}
}
