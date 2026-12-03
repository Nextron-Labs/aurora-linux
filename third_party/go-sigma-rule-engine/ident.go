// Modified by Nextron Systems GmbH, 2026. Original: github.com/markuskont/go-sigma-rule-engine v0.3.0 (Apache-2.0). See README.md.

package sigma

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

type identType int

func (i identType) String() string {
	switch i {
	case identKeyword:
		return "KEYWORD"
	case identSelection:
		return "SELECTION"
	default:
		return "UNK"
	}
}

const (
	identErr identType = iota
	identSelection
	identKeyword
)

func checkIdentType(name string, data interface{}) identType {
	t := reflectIdentKind(data)
	if strings.HasPrefix(name, "keyword") {
		if data == nil {
			return identKeyword
		}
		// Aurora patch: "keywords: {'|all': [...]}" is a keyword list with
		// the all modifier, not a field selection.
		if isKeywordAllMap(data) {
			return identKeyword
		}
		if t != identKeyword {
			return identErr
		}
	}
	return t
}

func reflectIdentKind(data interface{}) identType {
	switch v := data.(type) {
	case map[string]interface{}, map[interface{}]interface{}:
		return identSelection
	case []interface{}:
		k, ok := isSameKind(v)
		if !ok {
			return identErr
		}
		switch k {
		case reflect.Map:
			return identSelection
		default:
			return identKeyword
		}
	default:
		return identKeyword
	}
}

func newRuleFromIdent(rule interface{}, kind identType, noCollapseWS bool) (Branch, error) {
	switch kind {
	case identKeyword:
		return NewKeyword(rule, noCollapseWS)
	case identSelection:
		return NewSelectionBranch(rule, noCollapseWS)
	}
	return nil, fmt.Errorf("unknown rule kind, should be keyword or selection")
}

// Keyword is a container for patterns joined by logical disjunction
type Keyword struct {
	S StringMatcher
	stats
}

// Match implements Matcher
func (k Keyword) Match(msg Event) (bool, bool) {
	msgs, ok := msg.Keywords()
	if !ok {
		return false, false
	}
	for _, m := range msgs {
		if k.S.StringMatch(m) {
			return true, true
		}
	}
	return false, true
}

// isKeywordAllMap reports whether data is {"|all": [...]} (or "all"/"|contains|all").
func isKeywordAllMap(data interface{}) bool {
	_, ok := keywordAllPatterns(data)
	return ok
}

func keywordAllPatterns(data interface{}) ([]string, bool) {
	var key string
	var val interface{}
	switch m := data.(type) {
	case map[string]interface{}:
		if len(m) != 1 {
			return nil, false
		}
		for k, v := range m {
			key, val = k, v
		}
	case map[interface{}]interface{}:
		if len(m) != 1 {
			return nil, false
		}
		for k, v := range m {
			ks, ok := k.(string)
			if !ok {
				return nil, false
			}
			key, val = ks, v
		}
	default:
		return nil, false
	}
	// Only modifier-only keys ("|all"): a real field named "all" stays a selection.
	if !strings.HasPrefix(key, "|") {
		return nil, false
	}
	switch strings.TrimPrefix(key, "|") {
	case "all", "contains|all":
	default:
		return nil, false
	}
	list, ok := val.([]interface{})
	if !ok || len(list) == 0 {
		return nil, false
	}
	return castIfaceToString(list), true
}

// keywordAll matches when every pattern is found in at least one keyword.
type keywordAll struct{ S []StringMatcher }

// Match implements Matcher
func (k keywordAll) Match(msg Event) (bool, bool) {
	msgs, ok := msg.Keywords()
	if !ok {
		return false, false
	}
	for _, m := range k.S {
		found := false
		for _, v := range msgs {
			if m.StringMatch(v) {
				found = true
				break
			}
		}
		if !found {
			return false, true
		}
	}
	return true, true
}

func NewKeyword(expr interface{}, noCollapseWS bool) (Branch, error) {
	if pats, ok := keywordAllPatterns(expr); ok {
		all := keywordAll{}
		for _, p := range pats {
			m, err := NewStringMatcher(TextPatternKeyword, true, false, noCollapseWS, p)
			if err != nil {
				return nil, err
			}
			all.S = append(all.S, m)
		}
		return all, nil
	}
	return newPlainKeyword(expr, noCollapseWS)
}

func newPlainKeyword(expr interface{}, noCollapseWS bool) (*Keyword, error) {
	switch val := expr.(type) {
	case []string:
		return newStringKeyword(TextPatternKeyword, true, noCollapseWS, val...)
	case []interface{}:
		k, ok := isSameKind(val)
		if !ok {
			return nil, ErrInvalidKind{
				Kind:     reflect.Array,
				T:        identKeyword,
				Critical: false,
				Msg:      "mixed type slice",
			}
		}
		switch v := k; {
		case v == reflect.String:
			return newStringKeyword(TextPatternKeyword, true, noCollapseWS, castIfaceToString(val)...)
		case v == reflect.Int:
			// Aurora patch: integer keywords must equal a whole value
			// ("init 0"), a substring match would hit any value with a digit.
			return newStringKeyword(TextPatternNone, false, noCollapseWS, castIfaceToString(val)...)
		default:
			return nil, ErrInvalidKind{
				Kind:     v,
				T:        identKeyword,
				Critical: false,
				Msg:      "unsupported data type",
			}
		}

	default:
		// TODO
		return nil, ErrInvalidKeywordConstruct{Expr: expr}
	}
}

func newStringKeyword(mod TextPatternModifier, lower, noCollapseWS bool, patterns ...string) (*Keyword, error) {
	matcher, err := NewStringMatcher(mod, lower, false, noCollapseWS, patterns...)
	if err != nil {
		return nil, err
	}
	return &Keyword{S: matcher}, nil
}

type SelectionNumItem struct {
	Key     string
	Pattern NumMatcher
}

type SelectionStringItem struct {
	Key     string
	Pattern StringMatcher
}

type Selection struct {
	N []SelectionNumItem
	S []SelectionStringItem
	stats
}

// Match implements Matcher
// TODO - numeric and boolean pattern match
func (s Selection) Match(msg Event) (bool, bool) {
	for _, v := range s.N {
		val, ok := msg.Select(v.Key)
		if !ok {
			return false, false
		}
		switch vt := val.(type) {
		case string:
			n, err := strconv.Atoi(vt)
			if err != nil {
				// TODO - better debugging
				return false, true
			}
			if !v.Pattern.NumMatch(n) {
				return false, true
			}
		case float64:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(int(vt)) {
				return false, true
			}
		case int:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(vt) {
				return false, true
			}
		case int64:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(int(vt)) {
				return false, true
			}
		case int32:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(int(vt)) {
				return false, true
			}
		case uint:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(int(vt)) {
				return false, true
			}
		case uint32:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(int(vt)) {
				return false, true
			}
		case uint64:
			// JSON numbers are all by spec float64 values
			if !v.Pattern.NumMatch(int(vt)) {
				return false, true
			}
		}
	}
	for _, v := range s.S {
		val, ok := msg.Select(v.Key)
		if !ok {
			return false, false
		}
		switch vt := val.(type) {
		case string:
			if !v.Pattern.StringMatch(vt) {
				return false, true
			}
		case float64:
			// TODO - tmp hack that also loses floating point accuracy
			if !v.Pattern.StringMatch(strconv.Itoa(int(vt))) {
				return false, true
			}
		default:
			s.incrementMismatchCount()
			return false, true
		}
	}
	return true, true
}

func (s *Selection) incrementMismatchCount() *Selection {
	s.stats.TypeMismatchCount++
	return s
}

func newSelectionFromMap(expr map[string]interface{}, noCollapseWS bool) (*Selection, error) {
	sel := &Selection{S: make([]SelectionStringItem, 0)}
	for key, pattern := range expr {
		var mod TextPatternModifier
		var all bool
		// Aurora patch: Sigma matching is case-insensitive unless |cased is set.
		lower := true
		// Aurora patch: regex sub-modifiers |re|i, |re|m, |re|s.
		var reFlags string
		if strings.Contains(key, "|") {
			bits := strings.Split(key, "|")
			// allow support for longer chaining later on; simplifies specifier validation as well (I think)
			for _, curBit := range bits[1:] {
				//excepting 'all', the supported modifiers are mutually exclusive; last one wins
				switch curBit {
				case "startswith":
					mod = TextPatternPrefix
				case "endswith":
					mod = TextPatternSuffix
				case "re":
					mod = TextPatternRegex //this is really a type, not a transformation per spec
				case "contains":
					mod = TextPatternContains
				case "all":
					all = true
				case "cidr":
					mod = TextPatternCIDR
				case "cased":
					lower = false
				case "i", "m", "s":
					if !strings.Contains(reFlags, curBit) {
						reFlags += curBit
					}
				default:
					return nil, fmt.Errorf("selection key %s specifier %s invalid",
						key, curBit)
				}
			}
			if reFlags != "" && mod != TextPatternRegex {
				return nil, fmt.Errorf("selection key %s: regex flags %q require the re modifier",
					key, reFlags)
			}
			//strip off the specifier from the key so we can look it up correctly
			key = bits[0]
		}
		if reFlags != "" {
			pattern = withRegexFlags(pattern, reFlags)
		}
		switch pat := pattern.(type) {
		case string:
			m, err := NewStringMatcher(mod, lower, all, noCollapseWS, pat)
			if err != nil {
				return nil, err
			}
			sel.S = append(sel.S, SelectionStringItem{Key: key, Pattern: m})
		case int:
			m, err := NewNumMatcher(pat)
			if err != nil {
				return nil, err
			}
			sel.N = func() []SelectionNumItem {
				item := SelectionNumItem{
					Key: key, Pattern: m,
				}
				if sel.N == nil {
					sel.N = []SelectionNumItem{item}
				}
				return append(sel.N, item)
			}()
		case []interface{}:
			// TODO - move this part to separate function and reuse in NewKeyword
			k, ok := isSameKind(pat)
			if !ok {
				return nil, ErrInvalidKind{
					Kind:     reflect.Array,
					T:        identKeyword,
					Critical: false,
					Msg:      "mixed type slice",
				}
			}
			switch k {
			case reflect.String:
				m, err := NewStringMatcher(mod, lower, all, noCollapseWS, castIfaceToString(pat)...)
				if err != nil {
					return nil, err
				}
				sel.S = append(sel.S, SelectionStringItem{Key: key, Pattern: m})
			case reflect.Int:
				m, err := NewNumMatcher(castIfaceToInt(pat)...)
				if err != nil {
					return nil, err
				}
				sel.N = func() []SelectionNumItem {
					item := SelectionNumItem{
						Key: key, Pattern: m,
					}
					if sel.N == nil {
						sel.N = []SelectionNumItem{item}
					}
					return append(sel.N, item)
				}()
			default:
				return nil, ErrInvalidKind{
					Kind:     k,
					T:        identKeyword,
					Critical: false,
					Msg:      "unsupported data type",
				}
			}
		default:
			if t := reflect.TypeOf(pattern); t != nil {
				return nil, ErrInvalidKind{
					Kind:     t.Kind(),
					T:        identSelection,
					Critical: true,
					Msg:      "unsupported selection value",
				}
			}
			return nil, ErrUnableToReflect
		}
	}
	return sel, nil
}

func NewSelectionBranch(expr interface{}, noCollapseWS bool) (Branch, error) {
	switch v := expr.(type) {
	case []interface{}:
		selections := make([]Branch, 0)
		for _, item := range v {
			b, err := NewSelectionBranch(item, noCollapseWS)
			if err != nil {
				return nil, err
			}
			selections = append(selections, b)
		}
		return NodeSimpleOr(selections).Reduce(), nil
	case map[interface{}]interface{}:
		return newSelectionFromMap(cleanUpInterfaceMap(v), noCollapseWS)
	case nil:
		// Aurora patch: an empty "-" list item; upstream panicked on it below.
		return nil, fmt.Errorf("selection list has an empty item")
	default:
		return nil, ErrInvalidKind{
			Kind:     reflect.TypeOf(expr).Kind(),
			T:        identSelection,
			Critical: true,
			Msg:      "unsupported selection root container",
		}
	}
}

func isSameKind(data []interface{}) (reflect.Kind, bool) {
	var current, last reflect.Kind
	for i, d := range data {
		cType := reflect.TypeOf(d)
		if cType == nil {
			return reflect.Invalid, false
		}
		current = cType.Kind()
		if i > 0 {
			if current != last {
				return current, false
			}
		}
		last = current
	}
	return current, true
}

func castIfaceToString(items []interface{}) []string {
	tx := make([]string, 0)
	for _, val := range items {
		tx = append(tx, fmt.Sprintf("%v", val))
	}
	return tx
}

func castIfaceToInt(items []interface{}) []int {
	tx := make([]int, 0)
	for _, val := range items {
		if n, ok := val.(int); ok {
			tx = append(tx, n)
		}
	}
	return tx
}

// Yaml can have non-string keys, so go-yaml unmarshals to map[interface{}]interface{}
// really annoying
func cleanUpInterfaceMap(rx map[interface{}]interface{}) map[string]interface{} {
	tx := make(map[string]interface{})
	for k, v := range rx {
		tx[fmt.Sprintf("%v", k)] = v
	}
	return tx
}

// stats holds various rule statistics
type stats struct {
	TypeMismatchCount uint64
}

// withRegexFlags prefixes each regex in pattern (a string or a list of
// strings) with the Go inline flags, e.g. "(?i)". Aurora patch for the Sigma
// |re|i, |re|m and |re|s sub-modifiers.
func withRegexFlags(pattern interface{}, flags string) interface{} {
	switch pat := pattern.(type) {
	case string:
		return "(?" + flags + ")" + pat
	case []interface{}:
		out := make([]interface{}, len(pat))
		for i, item := range pat {
			if s, ok := item.(string); ok {
				out[i] = "(?" + flags + ")" + s
			} else {
				out[i] = item
			}
		}
		return out
	default:
		return pattern
	}
}
