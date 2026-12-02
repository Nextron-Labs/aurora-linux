package sigma

import (
	"sort"

	sigma "github.com/Nextron-Labs/aurora-linux/third_party/go-sigma-rule-engine"
	log "github.com/sirupsen/logrus"
)

// Literal prefilter. Most rules look for literals (|contains, keywords,
// endswith, ...) that a given event does not contain, but evaluating a rule
// scans every field value once per pattern, so the cost of an event grew with
// rules x patterns x field bytes and an exec with a multi-KB command line took
// milliseconds. The prefilter scans each field value once per event for every
// literal of every rule (one Aho-Corasick pass) and skips the rules that
// cannot match because a literal they need is absent. Rules that pass are
// evaluated as before, so the results are the same.

// scopeKeywords is the scope of atoms that must occur in a keyword value;
// scope i > 0 is the field prefilter.fields[i].
const scopeKeywords = 0

type scopedLiteral struct {
	scope int32
	lit   int32
}

type prefilter struct {
	lits   *sigma.LiteralSet
	fields []string // by scope; fields[0] is unused (keywords)
	// rules[i] is the condition for ruleset.Rules[i] in conjunctive normal
	// form; nil means the rule is always evaluated.
	rules [][][]scopedLiteral
}

// newPrefilter compiles the rules' required literals. Rules are added smallest
// first while the automaton stays within sigma.MaxLiteralSetEntries; a rule
// without required literals, or that does not fit, is always evaluated. It
// returns nil (no prefiltering) if no rule is prefiltered.
func newPrefilter(trees []*sigma.Tree) *prefilter {
	reqs := make([]sigma.Requirement, len(trees))
	size := make([]int, len(trees))
	order := make([]int, 0, len(trees))
	for i, tree := range trees {
		reqs[i], size[i] = cheapestClauses(tree.RequiredAtoms())
		if len(reqs[i]) == 0 {
			continue
		}
		order = append(order, i)
	}
	sort.SliceStable(order, func(a, b int) bool { return size[order[a]] < size[order[b]] })

	pf := &prefilter{fields: []string{""}, rules: make([][][]scopedLiteral, len(trees))}
	litID := map[string]int32{}
	scopeID := map[string]int32{}
	var lits []string
	var distinct [256]bool
	totalBytes, distinctBytes, skipped := 0, 0, 0
	for _, i := range order {
		// Would the rule's new literals still fit?
		newBytes, newDistinct := 0, 0
		seenNew := distinct
		for _, clause := range reqs[i] {
			for _, a := range clause {
				if _, ok := litID[a.Token]; ok {
					continue
				}
				newBytes += len(a.Token)
				for j := 0; j < len(a.Token); j++ {
					if !seenNew[a.Token[j]] {
						seenNew[a.Token[j]] = true
						newDistinct++
					}
				}
			}
		}
		if sigma.LiteralSetEntries(totalBytes+newBytes, distinctBytes+newDistinct) > sigma.MaxLiteralSetEntries {
			skipped++
			continue
		}
		distinct = seenNew
		distinctBytes += newDistinct

		clauses := make([][]scopedLiteral, 0, len(reqs[i]))
		for _, clause := range reqs[i] {
			c := make([]scopedLiteral, 0, len(clause))
			for _, a := range clause {
				id, ok := litID[a.Token]
				if !ok {
					id = int32(len(lits))
					litID[a.Token] = id
					lits = append(lits, a.Token)
					totalBytes += len(a.Token)
				}
				scope := int32(scopeKeywords)
				if !a.Keywords {
					if scope, ok = scopeID[a.Field]; !ok {
						scope = int32(len(pf.fields))
						scopeID[a.Field] = scope
						pf.fields = append(pf.fields, a.Field)
					}
				}
				c = append(c, scopedLiteral{scope: scope, lit: id})
			}
			clauses = append(clauses, c)
		}
		pf.rules[i] = clauses
	}
	if skipped > 0 {
		log.WithField("rules", skipped).Warn("SigmaConsumer: too many rule literals for the prefilter; these rules are evaluated for every event")
	}
	if len(lits) == 0 {
		return nil
	}
	set, err := sigma.NewLiteralSet(lits)
	if err != nil {
		// Not expected: the literals were checked to fit above.
		log.WithError(err).Warn("SigmaConsumer: literal prefilter disabled, every rule is evaluated for every event")
		return nil
	}
	pf.lits = set
	return pf
}

// maxRuleLiteralBytes caps the literals kept per rule beyond its cheapest
// clause. One or two selective clauses (Image|endswith '/node') filter as well
// as all of them, and a clause listing a thousand package names would only
// grow the automaton.
const maxRuleLiteralBytes = 1024

// cheapestClauses keeps the clauses of req with the fewest literal bytes:
// always the cheapest, then more while the total stays within
// maxRuleLiteralBytes. Any subset of the clauses is still a necessary
// condition. It also returns the total literal bytes kept.
func cheapestClauses(req sigma.Requirement) (sigma.Requirement, int) {
	if len(req) == 0 {
		return nil, 0
	}
	cost := func(c []sigma.Atom) int {
		n := 0
		for _, a := range c {
			n += len(a.Token)
		}
		return n
	}
	sorted := append(sigma.Requirement(nil), req...)
	sort.SliceStable(sorted, func(a, b int) bool { return cost(sorted[a]) < cost(sorted[b]) })
	total := cost(sorted[0])
	n := 1
	for ; n < len(sorted); n++ {
		c := cost(sorted[n])
		if total+c > maxRuleLiteralBytes {
			break
		}
		total += c
	}
	return sorted[:n], total
}

// ruleCount is the number of rules with a literal condition (nil-safe).
func (pf *prefilter) ruleCount() int {
	if pf == nil {
		return 0
	}
	n := 0
	for _, r := range pf.rules {
		if r != nil {
			n++
		}
	}
	return n
}

// eventLiterals records, for one event, which literals occur in each scope.
// Scopes are computed when a rule first needs them, through the same
// Select/Keywords calls the rules use.
type eventLiterals struct {
	pf    *prefilter
	w     *sigmaEventWrapper
	words int
	// scope state: 0 not computed, 1 computed (bits), 2 value is not a string
	// (every literal counts as present)
	state []uint8
	bits  [][]uint64
	// vals caches the literals found in each distinct value, so a value that
	// is both a field and a keyword value is scanned once.
	vals    []string
	valBits [][]uint64
}

func newEventLiterals(pf *prefilter, w *sigmaEventWrapper) *eventLiterals {
	n := len(pf.fields)
	return &eventLiterals{
		pf:    pf,
		w:     w,
		words: pf.lits.Words(),
		state: make([]uint8, n),
		bits:  make([][]uint64, n),
	}
}

// mayMatch reports whether rule i can match the event. False means a literal
// the rule needs is absent, so the rule does not match.
func (e *eventLiterals) mayMatch(i int) bool {
	for _, clause := range e.pf.rules[i] {
		found := false
		for _, a := range clause {
			if e.has(a) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (e *eventLiterals) has(a scopedLiteral) bool {
	switch e.state[a.scope] {
	case 0:
		e.compute(a.scope)
		return e.has(a)
	case 2:
		return true
	}
	return e.bits[a.scope][a.lit>>6]&(1<<(uint(a.lit)&63)) != 0
}

func (e *eventLiterals) compute(scope int32) {
	e.state[scope] = 1
	if scope == scopeKeywords {
		kws, _ := e.w.Keywords()
		switch len(kws) {
		case 0:
			e.bits[scope] = make([]uint64, e.words)
		case 1:
			e.bits[scope] = e.scan(kws[0])
		default:
			acc := make([]uint64, e.words)
			for _, v := range kws {
				for j, b := range e.scan(v) {
					acc[j] |= b
				}
			}
			e.bits[scope] = acc
		}
		return
	}
	v, ok := e.w.Select(e.pf.fields[scope])
	if !ok {
		e.bits[scope] = make([]uint64, e.words) // absent field: no literal
		return
	}
	s, isString := v.(string)
	if !isString {
		e.state[scope] = 2
		return
	}
	e.bits[scope] = e.scan(s)
}

// scan returns the literals that occur in v. The result is shared; do not
// modify it.
func (e *eventLiterals) scan(v string) []uint64 {
	for i, s := range e.vals {
		if s == v {
			return e.valBits[i]
		}
	}
	bits := make([]uint64, e.words)
	e.pf.lits.Scan(v, bits)
	e.vals = append(e.vals, v)
	e.valBits = append(e.valBits, bits)
	return bits
}
