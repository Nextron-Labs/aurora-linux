// Modified by Nextron Systems GmbH, 2026. Original: github.com/markuskont/go-sigma-rule-engine v0.3.0 (Apache-2.0). See README.md.

package sigma

import (
	"fmt"
	"sort"

	"github.com/gobwas/glob"
)

// Tree represents the full AST for a sigma rule
type Tree struct {
	Root Branch
	Rule *RuleHandle
}

// Match implements Matcher
func (t Tree) Match(e Event) (bool, bool) {
	return t.Root.Match(e)
}

func (t Tree) Eval(e Event) (*Result, bool) {
	match, applicable := t.Match(e)
	if !applicable {
		return nil, false
	}
	if t.Rule == nil && match {
		return &Result{}, true
	}
	if match {
		return &Result{
			ID:    t.Rule.ID,
			Title: t.Rule.Title,
			Tags:  t.Rule.Tags,
		}, true
	}
	return nil, false
}

// NamedBranch labels the branch built for one detection item (for example
// "selection_files") so that a match can say which items it came from. It
// matches exactly like the branch it wraps.
type NamedBranch struct {
	Name string
	B    Branch
}

// Match implements Matcher
func (n NamedBranch) Match(e Event) (bool, bool) { return n.B.Match(e) }

// NewTree parses rule handle into an abstract syntax tree
func NewTree(r RuleHandle) (*Tree, error) {
	if r.Detection == nil {
		return nil, ErrMissingDetection{}
	}
	expr, ok := r.Detection["condition"].(string)
	if !ok {
		return nil, ErrMissingCondition{}
	}

	p := &parser{
		lex:          lex(expr),
		condition:    expr,
		sigma:        r.Detection,
		noCollapseWS: r.NoCollapseWS,
	}
	if err := p.run(); err != nil {
		return nil, err
	}
	t := &Tree{
		Root: p.result,
		Rule: &r,
	}
	return t, nil
}

// newBranch builds a binary tree from token list
// sequence and group validation should be done before invoking newBranch
func newBranch(d Detection, t []Item, depth int, noCollapseWS bool) (Branch, error) {
	rx := genItems(t)

	and := make(NodeSimpleAnd, 0)
	or := make(NodeSimpleOr, 0)
	var negated bool
	var wildcard Token

	for item := range rx {
		switch item.T {
		case TokIdentifier:
			val, ok := d[item.Val]
			if !ok {
				return nil, ErrMissingConditionItem{Key: item.Val}
			}
			if val == nil {
				return nil, ErrEmptyIdentifier{Key: item.Val}
			}
			b, err := newRuleFromIdent(val, checkIdentType(item.Val, val), noCollapseWS)
			if err != nil {
				return nil, err
			}
			and = append(and, newNodeNotIfNegated(NamedBranch{Name: item.Val, B: b}, negated))
			negated = false
		case TokKeywordAnd:
			// no need to do anything special here
		case TokKeywordOr:
			// fill OR gate with collected AND nodes
			// reduce will strip AND logic if only one token has been collected
			or = append(or, and.Reduce())
			// reset existing AND collector
			and = make(NodeSimpleAnd, 0)
		case TokKeywordNot:
			negated = true
		case TokSepLpar:
			// recursively create new branch and append to existing list
			// then skip to next token after grouping
			b, err := newBranch(d, extractGroup(rx), depth+1, noCollapseWS)
			if err != nil {
				return nil, err
			}
			and = append(and, newNodeNotIfNegated(b, negated))
			negated = false
		case TokIdentifierAll:
			switch wildcard {
			case TokStAll:
				rules, err := extractAllToRules(d, noCollapseWS)
				if err != nil {
					return nil, err
				}
				and = append(and, newNodeNotIfNegated(NodeSimpleAnd(rules), negated))
				negated = false
			case TokStOne:
				rules, err := extractAllToRules(d, noCollapseWS)
				if err != nil {
					return nil, err
				}
				and = append(and, newNodeNotIfNegated(NodeSimpleOr(rules), negated))
				negated = false
			default:
				return nil, fmt.Errorf("invalid wildcard ident, missing 1 of/ all of prefix")
			}
		case TokIdentifierWithWildcard:
			switch wildcard {
			case TokStAll:
				// build logical conjunction
				rules, err := extractAndBuildBranches(d, item.Glob(), noCollapseWS)
				if err != nil {
					return nil, fmt.Errorf("failed to extract and build branch for '%s': %s", item, err)
				}
				and = append(and, newNodeNotIfNegated(NodeSimpleAnd(rules), negated))
				negated = false
			case TokStOne:
				// build logical disjunction
				rules, err := extractAndBuildBranches(d, item.Glob(), noCollapseWS)
				if err != nil {
					return nil, fmt.Errorf("failed to extract and build branch for '%s': %s", item, err)
				}
				and = append(and, newNodeNotIfNegated(NodeSimpleOr(rules), negated))
				negated = false
			default:
				// invalid case, did not see 1of/allof statement before wildcard ident
				return nil, fmt.Errorf("invalid wildcard ident, missing 1 of/ all of prefix")
			}
			wildcard = TokBegin
		case TokStAll:
			wildcard = TokStAll
		case TokStOne:
			wildcard = TokStOne
		case TokSepRpar:
			return nil, fmt.Errorf("parser error, should not see %s",
				TokSepRpar)
		default:
			return nil, ErrUnsupportedToken{
				Msg: fmt.Sprintf("%s | %s", item.T, item.T.Literal()),
			}
		}
	}
	or = append(or, newNodeNotIfNegated(and.Reduce(), negated))

	return or.Reduce(), nil
}

func extractGroup(rx <-chan Item) []Item {
	// fn is called when newBranch hits TokSepLpar
	// it will be consumed, so balance is already 1
	balance := 1
	group := make([]Item, 0)
	for item := range rx {
		if balance > 0 {
			group = append(group, item)
		}
		switch item.T {
		case TokSepLpar:
			balance++
		case TokSepRpar:
			balance--
			if balance == 0 {
				return group[:len(group)-1]
			}
		default:
		}
	}
	return group
}

func extractAndBuildBranches(d Detection, g *glob.Glob, noCollapseWS bool) ([]Branch, error) {
	idents, err := extractWildcardIdents(d, g)
	if err != nil {
		return nil, err
	}
	rules := make(NodeSimpleAnd, len(idents))
	for i, id := range idents {
		v := id.val
		// Aurora patch: a "selection_*" ident holding plain strings is a
		// keyword list, not a field selection.
		kind := identSelection
		if k := reflectIdentKind(v); k == identKeyword {
			kind = identKeyword
		}
		b, err := newRuleFromIdent(v, kind, noCollapseWS)
		if err != nil {
			return nil, err
		}
		rules[i] = NamedBranch{Name: id.key, B: b}
	}
	return rules, nil
}

type namedIdent struct {
	key string
	val interface{}
}

func extractWildcardIdents(d Detection, g *glob.Glob) ([]namedIdent, error) {
	if g == nil {
		return nil, fmt.Errorf("passed glob was nil (failed to compile)")
	}
	rules := make([]namedIdent, 0)
	for k, v := range d {
		if (*g).Match(k) {
			if v == nil {
				return nil, ErrEmptyIdentifier{Key: k}
			}
			rules = append(rules, namedIdent{key: k, val: v})
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].key < rules[j].key })
	if len(rules) == 0 {
		return nil, fmt.Errorf("ident did not match any values")
	}
	return rules, nil
}

// Aurora patch: an empty identifier, and "them" without any identifier, are
// errors. Upstream panicked on the first and turned "all of them" without
// identifiers into an empty conjunction that matches every event.
func extractAllToRules(d Detection, noCollapseWS bool) ([]Branch, error) {
	rules := make([]Branch, 0)
	for k, v := range d.Extract() {
		if v == nil {
			return nil, ErrEmptyIdentifier{Key: k}
		}
		b, err := newRuleFromIdent(v, checkIdentType(k, v), noCollapseWS)
		if err != nil {
			return nil, err
		}
		rules = append(rules, NamedBranch{Name: k, B: b})
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("condition uses %q but the detection has no identifiers", TokIdentifierAll.Literal())
	}
	return rules, nil
}
