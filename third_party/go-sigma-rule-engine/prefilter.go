// Added by Nextron Systems GmbH, 2026; not part of github.com/markuskont/go-sigma-rule-engine v0.3.0. Apache-2.0, see LICENSE.
// Literal prefilter: Tree.RequiredAtoms derives, from a rule tree, literals
// that must occur in an event for the rule to match, and LiteralSet finds which
// of many literals occur in a value in one pass. A caller that skips the rules
// whose literals are absent gets the same results with one scan per field value
// instead of one scan per rule, pattern and value.

package sigma

import (
	"fmt"
	"sort"
	"strings"
)

// Atom is a literal that must occur in an event: in the value of Field, or, if
// Keywords is set, in one of the keyword values (Event.Keywords). Token is not
// empty and has no upper-case ASCII letter. It occurs in a value if the value
// contains it with ASCII-only case folding, the way the matchers fold.
type Atom struct {
	Field    string
	Keywords bool
	Token    string
}

// Requirement is a necessary condition for a rule to match, in conjunctive
// normal form: the rule can only match an event in which every clause has at
// least one atom that occurs. An empty Requirement says nothing; the rule must
// always be evaluated.
//
// A selection's field value is the string Event.Select returns for the field.
// If Select returns no value, no atom of that field occurs. If it returns a
// value that is not a string, the caller must treat every atom of the field as
// occurring.
type Requirement [][]Atom

// RequiredAtoms returns a necessary condition for the rule to match. It only
// uses what the matchers guarantee: a |contains, equals, startswith or
// endswith value, and every plain-text run of a value with wildcards, occurs in
// the value it matches. Regexes, CIDR networks, numbers, wildcard values with
// ranges or alternatives, and anything under a "not" add no condition. A
// literal with whitespace adds none either if whitespace is collapsed before
// matching.
func (t *Tree) RequiredAtoms() Requirement {
	if t == nil || t.Root == nil {
		return nil
	}
	return branchAtoms(t.Root)
}

func branchAtoms(b Branch) Requirement {
	switch n := b.(type) {
	case *Keyword:
		return matcherAtoms(n.S, "", true)
	case Keyword:
		return matcherAtoms(n.S, "", true)
	case keywordAll:
		var out Requirement
		for _, m := range n.S {
			out = append(out, matcherAtoms(m, "", true)...)
		}
		return out
	case *keywordAll:
		return branchAtoms(*n)
	case *Selection:
		return selectionAtoms(n)
	case Selection:
		return selectionAtoms(&n)
	case NodeAnd:
		return append(branchAtoms(n.L), branchAtoms(n.R)...)
	case *NodeAnd:
		return append(branchAtoms(n.L), branchAtoms(n.R)...)
	case NodeSimpleAnd:
		var out Requirement
		for _, c := range n {
			out = append(out, branchAtoms(c)...)
		}
		return out
	case NodeOr:
		return anyOf(branchAtoms(n.L), branchAtoms(n.R))
	case *NodeOr:
		return anyOf(branchAtoms(n.L), branchAtoms(n.R))
	case NodeSimpleOr:
		alts := make([]Requirement, 0, len(n))
		for _, c := range n {
			alts = append(alts, branchAtoms(c))
		}
		return anyOf(alts...)
	}
	// NodeNot (a negation matches when its branch does not) and node types
	// this analysis does not know add no condition.
	return nil
}

// selectionAtoms: a selection matches only if every string item matches.
func selectionAtoms(s *Selection) Requirement {
	var out Requirement
	for _, item := range s.S {
		out = append(out, matcherAtoms(item.Pattern, item.Key, false)...)
	}
	return out
}

// anyOf is the condition for "one of alts matches": one clause made of one
// clause of each alternative. If an alternative has no condition, neither
// has the disjunction.
func anyOf(alts ...Requirement) Requirement {
	var clause []Atom
	for _, r := range alts {
		if len(r) == 0 {
			return nil
		}
		clause = append(clause, bestClause(r)...)
	}
	return Requirement{clause}
}

// bestClause picks the clause whose shortest token is longest: long literals
// are rarer, so the condition filters more.
func bestClause(r Requirement) []Atom {
	best, bestLen := 0, -1
	for i, c := range r {
		if l := shortestToken(c); l > bestLen {
			best, bestLen = i, l
		}
	}
	return r[best]
}

func shortestToken(c []Atom) int {
	n := -1
	for _, a := range c {
		if n < 0 || len(a.Token) < n {
			n = len(a.Token)
		}
	}
	return n
}

// matcherAtoms is the condition for m to match a value of field (or a keyword
// value if keywords is set).
func matcherAtoms(m StringMatcher, field string, keywords bool) Requirement {
	atom := func(token string, noCollapseWS bool) Requirement {
		// The matchers collapse runs of whitespace in the value to one space
		// unless noCollapseWS is set, so a value can match a token with
		// whitespace without containing it. A token without whitespace sits
		// inside a run of non-whitespace bytes, which collapsing leaves alone.
		if token == "" || (!noCollapseWS && strings.ContainsAny(token, collapsedSpace)) {
			return nil
		}
		return Requirement{{{Field: field, Keywords: keywords, Token: asciiLower(token)}}}
	}
	switch p := m.(type) {
	case ContainsPattern:
		return atom(p.Token, p.NoCollapseWS)
	case ContentPattern:
		return atom(p.Token, p.NoCollapseWS)
	case PrefixPattern:
		return atom(p.Token, p.NoCollapseWS)
	case SuffixPattern:
		return atom(p.Token, p.NoCollapseWS)
	case StarPattern:
		var out Requirement
		for _, part := range p.Parts {
			out = append(out, atom(part, p.NoCollapseWS)...)
		}
		return out
	case GlobPattern:
		var out Requirement
		for _, lit := range p.literals {
			out = append(out, atom(lit, p.NoCollapseWS)...)
		}
		return out
	case StringMatchers:
		alts := make([]Requirement, 0, len(p))
		for _, c := range p {
			alts = append(alts, matcherAtoms(c, field, keywords))
		}
		return anyOf(alts...)
	case StringMatchersConj:
		var out Requirement
		for _, c := range p {
			out = append(out, matcherAtoms(c, field, keywords)...)
		}
		return out
	}
	// Regex, glob, CIDR and unknown matchers add no condition.
	return nil
}

// collapsedSpace is what gWSCollapse (\s, RE2's [\t\n\f\r ]) matches.
const collapsedSpace = "\t\n\f\r "

// globLiterals returns the runs of plain text in a gobwas glob pattern, as the
// glob lexer reads them: "*" and "?" end a run, a backslash makes the next
// character plain, and "]", "}" and "," are plain outside a range or an
// alternative. Every text the pattern matches contains every run. It returns
// nil, which adds no condition, for a pattern with a range ("[") or
// alternatives ("{"), with a NUL (which ends the pattern for the lexer), or
// that is not valid UTF-8 or has U+FFFD: the glob engine reads the text as
// runes, so an invalid byte in the text would equal U+FFFD in the pattern.
func globLiterals(p string) []string {
	if strings.IndexByte(p, 0) >= 0 || !canBypassGlob(p) {
		return nil
	}
	var out []string
	var run []byte
	flush := func() {
		if len(run) > 0 {
			out = append(out, string(run))
			run = run[:0]
		}
	}
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '\\':
			// The next rune is plain. Its continuation bytes (>= 0x80)
			// are never special, so copying the first byte is enough. A
			// trailing backslash escapes nothing and is dropped.
			if i+1 < len(p) {
				i++
				run = append(run, p[i])
			}
		case '*', '?':
			flush()
		case '[', '{':
			return nil
		default:
			run = append(run, c)
		}
	}
	flush()
	return out
}

// String renders the requirement for debugging, e.g.
// (CommandLine:"wget" | CommandLine:"curl") & (keywords:"/dev/tcp/").
func (r Requirement) String() string {
	clauses := make([]string, 0, len(r))
	for _, c := range r {
		atoms := make([]string, 0, len(c))
		for _, a := range c {
			scope := a.Field
			if a.Keywords {
				scope = "keywords"
			}
			atoms = append(atoms, fmt.Sprintf("%s:%q", scope, a.Token))
		}
		sort.Strings(atoms)
		clauses = append(clauses, "("+strings.Join(atoms, " | ")+")")
	}
	return strings.Join(clauses, " & ")
}

// LiteralSet finds which of a set of literals occur in a text, with ASCII-only
// case folding, in one pass over the text (an Aho-Corasick automaton). Literals
// must not have upper-case ASCII letters. It is safe for concurrent use.
type LiteralSet struct {
	lits   []string
	nclass uint32
	class  [256]uint8
	// delta[s+c] for state base s (state number * nclass) and byte class c is
	// next<<1 | 1 if the next state ends a literal, next<<1 otherwise; next is
	// the next state's base.
	delta []uint32
	// outStart[i]:outStart[i+1] is the range in outs of the literals that end
	// in state i.
	outStart []int32
	outs     []int32
}

// MaxLiteralSetEntries bounds the transition table of a LiteralSet (4 bytes per
// entry, 16 MiB). The table has (B+1)*(D+1) entries for literals of B bytes in
// total (counting each distinct literal once) with D distinct byte values.
const MaxLiteralSetEntries = 1 << 22

// LiteralSetEntries is the size of the transition table for literals of
// totalBytes bytes with distinctBytes distinct byte values.
func LiteralSetEntries(totalBytes, distinctBytes int) int {
	return (totalBytes + 1) * (distinctBytes + 1)
}

// NewLiteralSet builds a LiteralSet. Literal i of lits is reported as bit i.
// It fails if a literal is empty or has an upper-case ASCII letter, or if the
// table would have more than MaxLiteralSetEntries entries.
func NewLiteralSet(lits []string) (*LiteralSet, error) {
	s := &LiteralSet{lits: append([]string(nil), lits...)}

	// Byte classes: one per (folded) byte that occurs in a literal, class 0
	// for every other byte.
	var seen [256]bool
	total := 0
	for _, l := range lits {
		if l == "" {
			return nil, fmt.Errorf("empty literal")
		}
		if asciiLower(l) != l {
			return nil, fmt.Errorf("literal %q has upper-case letters", l)
		}
		for i := 0; i < len(l); i++ {
			seen[l[i]] = true
		}
		total += len(l)
	}
	s.nclass = 1
	for b := 0; b < 256; b++ {
		if seen[b] {
			s.class[b] = uint8(s.nclass)
			s.nclass++
		}
	}
	for b := 'A'; b <= 'Z'; b++ {
		s.class[b] = s.class[b+('a'-'A')]
	}
	nc := int(s.nclass)
	if n := LiteralSetEntries(total, nc-1); n > MaxLiteralSetEntries {
		return nil, fmt.Errorf("%d literals of %d bytes need %d table entries, more than %d",
			len(lits), total, n, MaxLiteralSetEntries)
	}

	// Trie. goto_[state*nc+class] is the child or -1.
	goto_ := make([]int32, nc, (total+1)*nc)
	for i := range goto_ {
		goto_[i] = -1
	}
	own := [][]int32{nil}
	for id, l := range lits {
		st := 0
		for i := 0; i < len(l); i++ {
			c := int(s.class[l[i]])
			next := goto_[st*nc+c]
			if next < 0 {
				next = int32(len(own))
				goto_[st*nc+c] = next
				own = append(own, nil)
				for j := 0; j < nc; j++ {
					goto_ = append(goto_, -1)
				}
			}
			st = int(next)
		}
		own[st] = append(own[st], int32(id))
	}
	states := len(own)

	// Breadth-first: failure links, full transitions, and the literals each
	// state ends (its own and those of its failure state).
	fail := make([]int32, states)
	out := make([][]int32, states)
	out[0] = own[0]
	queue := make([]int32, 0, states)
	for c := 0; c < nc; c++ {
		if child := goto_[c]; child > 0 {
			fail[child] = 0
			queue = append(queue, child)
		} else {
			goto_[c] = 0
		}
	}
	for qi := 0; qi < len(queue); qi++ {
		u := int(queue[qi])
		out[u] = append(append([]int32(nil), own[u]...), out[fail[u]]...)
		f := int(fail[u])
		for c := 0; c < nc; c++ {
			if child := goto_[u*nc+c]; child >= 0 {
				fail[child] = goto_[f*nc+c]
				queue = append(queue, child)
			} else {
				goto_[u*nc+c] = goto_[f*nc+c]
			}
		}
	}

	s.delta = make([]uint32, states*nc)
	for i, next := range goto_ {
		e := uint32(int(next)*nc) << 1
		if len(out[next]) > 0 {
			e |= 1
		}
		s.delta[i] = e
	}
	s.outStart = make([]int32, states+1)
	for st := 0; st < states; st++ {
		s.outStart[st] = int32(len(s.outs))
		s.outs = append(s.outs, out[st]...)
	}
	s.outStart[states] = int32(len(s.outs))
	return s, nil
}

// Len is the number of literals.
func (s *LiteralSet) Len() int { return len(s.lits) }

// TableBytes is the size of the automaton's tables.
func (s *LiteralSet) TableBytes() int {
	return 4 * (len(s.delta) + len(s.outStart) + len(s.outs))
}

// Words is the number of uint64 words a result bit set for Scan needs.
func (s *LiteralSet) Words() int { return (len(s.lits) + 63) / 64 }

// Scan sets bit i of found (found[i/64] & 1<<(i%64)) for every literal i that
// occurs in text. It does not clear found. found must have Words() words.
func (s *LiteralSet) Scan(text string, found []uint64) {
	nc := s.nclass
	delta := s.delta
	st := uint32(0)
	for i := 0; i < len(text); i++ {
		e := delta[st+uint32(s.class[text[i]])]
		st = e >> 1
		if e&1 != 0 {
			state := st / nc
			for _, id := range s.outs[s.outStart[state]:s.outStart[state+1]] {
				found[id>>6] |= 1 << (uint(id) & 63)
			}
		}
	}
}
