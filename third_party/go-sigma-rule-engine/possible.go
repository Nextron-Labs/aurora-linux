// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Static analysis of a rule tree against the set of fields an event source can
// actually produce: Tree.Fields, Tree.CanMatch and Tree.MissingFields.

package sigma

import "sort"

// Fields returns, sorted and without duplicates, every event field named by the
// rule's selections, including those inside negated branches.
func (t *Tree) Fields() []string {
	seen := map[string]struct{}{}
	var out []string
	walkSelections(t.Root, true, func(sel *Selection) {
		for _, k := range selectionKeys(sel) {
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, k)
			}
		}
	})
	sort.Strings(out)
	return out
}

// CanMatch reports whether the rule could ever match if the only fields an
// event can have are those accepted by known. A selection needs all of its
// fields, so one unknown field makes it impossible; an "or" needs one possible
// branch. A negated branch is always satisfiable, because an event that lacks
// the negated fields does not match them, so keywords and negations never make
// a rule impossible.
func (t *Tree) CanMatch(known func(field string) bool) bool {
	return possible(t.Root, known)
}

// MissingFields returns, sorted, the fields that known rejects and that the
// rule needs, which is what makes CanMatch false. Fields that only appear inside
// a negated branch are left out: they never stop a rule from matching.
func (t *Tree) MissingFields(known func(field string) bool) []string {
	seen := map[string]struct{}{}
	var out []string
	walkSelections(t.Root, false, func(sel *Selection) {
		for _, k := range selectionKeys(sel) {
			if _, ok := seen[k]; ok || known(k) {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, k)
		}
	})
	sort.Strings(out)
	return out
}

func selectionKeys(s *Selection) []string {
	keys := make([]string, 0, len(s.N)+len(s.S))
	for _, i := range s.N {
		keys = append(keys, i.Key)
	}
	for _, i := range s.S {
		keys = append(keys, i.Key)
	}
	return keys
}

func possible(b Branch, known func(string) bool) bool {
	switch n := b.(type) {
	case NamedBranch:
		return possible(n.B, known)
	case *NamedBranch:
		return possible(n.B, known)
	case *Selection:
		return selectionPossible(n, known)
	case Selection:
		return selectionPossible(&n, known)
	case NodeAnd:
		return possible(n.L, known) && possible(n.R, known)
	case *NodeAnd:
		return possible(n.L, known) && possible(n.R, known)
	case NodeOr:
		return possible(n.L, known) || possible(n.R, known)
	case *NodeOr:
		return possible(n.L, known) || possible(n.R, known)
	case NodeSimpleAnd:
		for _, c := range n {
			if !possible(c, known) {
				return false
			}
		}
		return true
	case NodeSimpleOr:
		for _, c := range n {
			if possible(c, known) {
				return true
			}
		}
		return false
	case NodeNot, *NodeNot:
		return true
	}
	return true // keyword lists and node types this analysis does not know
}

func selectionPossible(s *Selection, known func(string) bool) bool {
	for _, k := range selectionKeys(s) {
		if !known(k) {
			return false
		}
	}
	return true
}

// walkSelections calls fn for every selection in the tree. It enters negated
// branches only if intoNot is true.
func walkSelections(b Branch, intoNot bool, fn func(*Selection)) {
	switch n := b.(type) {
	case NamedBranch:
		walkSelections(n.B, intoNot, fn)
	case *NamedBranch:
		walkSelections(n.B, intoNot, fn)
	case *Selection:
		fn(n)
	case Selection:
		fn(&n)
	case NodeAnd:
		walkSelections(n.L, intoNot, fn)
		walkSelections(n.R, intoNot, fn)
	case *NodeAnd:
		walkSelections(n.L, intoNot, fn)
		walkSelections(n.R, intoNot, fn)
	case NodeOr:
		walkSelections(n.L, intoNot, fn)
		walkSelections(n.R, intoNot, fn)
	case *NodeOr:
		walkSelections(n.L, intoNot, fn)
		walkSelections(n.R, intoNot, fn)
	case NodeSimpleAnd:
		for _, c := range n {
			walkSelections(c, intoNot, fn)
		}
	case NodeSimpleOr:
		for _, c := range n {
			walkSelections(c, intoNot, fn)
		}
	case NodeNot:
		if intoNot {
			walkSelections(n.B, intoNot, fn)
		}
	case *NodeNot:
		if intoNot {
			walkSelections(n.B, intoNot, fn)
		}
	}
}
