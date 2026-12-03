// Modified by Nextron Systems GmbH, 2026. Original: github.com/markuskont/go-sigma-rule-engine v0.3.0 (Apache-2.0). See README.md.

package sigma

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/gobwas/glob"
)

type TextPatternModifier int

const (
	TextPatternNone TextPatternModifier = iota
	TextPatternContains
	TextPatternPrefix
	TextPatternSuffix
	TextPatternAll
	TextPatternRegex
	TextPatternKeyword
	TextPatternCIDR
)

// func isValidSpecifier(in string) bool {
// 	return in == "contains" ||
// 		in == "endswith" ||
// 		in == "startswith"
// }

// NumMatcher is an atomic pattern for numeric item or list of items
type NumMatcher interface {
	// NumMatch implements NumMatcher
	NumMatch(int) bool
}

// NumMatchers holds multiple numeric matchers
type NumMatchers []NumMatcher

// NumMatch implements NumMatcher
func (n NumMatchers) NumMatch(val int) bool {
	for _, v := range n {
		if v.NumMatch(val) {
			return true
		}
	}
	return false
}

func NewNumMatcher(patterns ...int) (NumMatcher, error) {
	if len(patterns) == 0 {
		return nil, fmt.Errorf("no patterns defined for matcher object")
	}
	matcher := make(NumMatchers, 0)
	for _, p := range patterns {
		matcher = append(matcher, NumPattern{Val: p})
	}

	return func() NumMatcher {
		if len(matcher) == 1 {
			return matcher[0]
		}
		return matcher
	}(), nil
}

// StringMatcher is an atomic pattern that could implement glob, literal or regex matchers
type StringMatcher interface {
	// StringMatch implements StringMatcher
	StringMatch(string) bool
}

var gWSCollapse = regexp.MustCompile(`\s+`)

// handleWhitespace takes str and if the global configuration for collapsing whitespace is NOT turned off
// returns the string with whitespace collapsed (1+ spaces, tabs, etc... become single space); otherwise
// just returns the unmodified str; this only applies to non-regex rules and data hitting non-regex rules
func handleWhitespace(str string, noCollapseWS bool) string {
	if noCollapseWS { //do we collapse whitespace or not?  See config.NoCollapseWS (we collapse by default)
		return str
	}
	return gWSCollapse.ReplaceAllString(str, " ")
}

const (
	SIGMA_SPECIAL_WILDCARD      = byte('*')
	SIGMA_SPECIAL_SINGLE        = byte('?')
	SIGMA_SPECIAL_ESCAPE        = byte('\\')
	GLOB_SPECIAL_SQRBRKT_LEFT   = byte('[')
	GLOB_SPECIAL_SQRBRKT_RIGHT  = byte(']')
	GLOB_SPECIAL_CURLBRKT_LEFT  = byte('{')
	GLOB_SPECIAL_CURLBRKT_RIGHT = byte('}')
)

// Sigma has a different set of rules than the Glob library for escaping, so this function attempts to
// translate from Sigma escaping to gobwas/glob escaping.  For the most part we don't touch much of the
// escaped string; generally only when we see an unbalanced escape'd backslash (ex. '\' in Sigma needs to
// translated to '\\' for glob, '\\\' needs to translate to '\\\\', etc...).
//
// Generally we only need to really watch for runs of backslashes by themselves, in the case where you see
// a special character ('?' or '*') with an escape, any run of additional escapes should be valid by convention
// (e.g. '\\*' per Sigma is an escaped backslash with a wildcard while '\\\*' is an escaped backslash and escaped
// wildcard).
//
// Simga escaping rules per spec:
//   - Plain backslash not followed by a wildcard can be expressed as single '\' or double backslash '\\'. For simplicity reasons the single notation is recommended.
//   - A wildcard has to be escaped to handle it as a plain character: '\*'
//   - The backslash before a wildcard has to be escaped to handle the value as a backslash followed by a wildcard: '\\*'
//   - Three backslashes are necessary to escape both, the backslash and the wildcard and handle them as plain values: '\\\*'
//   - Three or four backslashes are handled as double backslash. Four are recommended for consistency reasons: '\\\\' results in the plain value '\\'
func escapeSigmaForGlob(str string) string {
	if str == "" { //quick out if empty
		return ""
	}

	//special "quotemeta"-like functionality for brackets in glob (they should be treated as plaintext)
	isBracket := func(b byte) bool {
		return b == GLOB_SPECIAL_SQRBRKT_LEFT || b == GLOB_SPECIAL_SQRBRKT_RIGHT ||
			b == GLOB_SPECIAL_CURLBRKT_LEFT || b == GLOB_SPECIAL_CURLBRKT_RIGHT
	}

	sLen := len(str)
	replStr := make([]byte, 2*sLen)
	x := (2 * sLen) - 1 //end of the replStr; we're working backwards

	wildcard := false // we enter wildcard mode when we see a '?' or '*' and exit when we see something other than '\' or wildcard
	slashCnt := 0     // to simplify balancing runs of escaped backslashes (without wildcards), we just count the number we've seen in a row
	for i := (sLen - 1); i >= 0; i-- {
		switch str[i] {
		case SIGMA_SPECIAL_WILDCARD, SIGMA_SPECIAL_SINGLE: //wildcard is on when we see one of these characters
			wildcard = true
		case SIGMA_SPECIAL_ESCAPE: //character is an escape (backslash)
			if !wildcard { //if we're no in wildcard mode, count the number of slashes we're putting out to ensure they're balanced
				slashCnt++
			}
		default: //any other character, ensure wildcard mode is off
			wildcard = false
		}

		//if we're no longer processing an escape character, check to see if we have a balanced count and if not, rebalance
		if str[i] != SIGMA_SPECIAL_ESCAPE && slashCnt > 0 {
			if (slashCnt % 2) != 0 {
				replStr[x] = SIGMA_SPECIAL_ESCAPE
				x-- //decrement x again as we're adding an extra char
			}
			slashCnt = 0
		}

		replStr[x] = str[i] //copy our current character to the output
		x--

		// special escape case for square/curly brackets; we need to escape these for glob
		// as they have a special meaning in the glob library but not in Sigma
		if isBracket(str[i]) {
			replStr[x] = SIGMA_SPECIAL_ESCAPE
			x-- //decrement x again as we're adding an extra char
		}
	}

	//one last slash count before exiting to catch leading backslashes
	if (slashCnt % 2) != 0 {
		replStr[x] = SIGMA_SPECIAL_ESCAPE
	} else {
		x++ //for return, move back to the first valid characgter if we haven't added a compensating slash
	}

	return string(replStr[x:])
}

func NewStringMatcher(
	mod TextPatternModifier,
	lower, all, noCollapseWS bool,
	patterns ...string,
) (StringMatcher, error) {
	if len(patterns) == 0 {
		return nil, fmt.Errorf("no patterns defined for matcher object")
	}
	matcher := make([]StringMatcher, 0)
	for _, p := range patterns {
		//process modifiers first
		switch mod {
		case TextPatternCIDR: // IP address in network (Sigma |cidr)
			prefix, err := netip.ParsePrefix(strings.TrimSpace(p))
			if err != nil {
				return nil, fmt.Errorf("invalid cidr %q: %w", p, err)
			}
			matcher = append(matcher, CIDRPattern{Prefix: prefix.Masked()})
		case TextPatternRegex: //regex per spec
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, err
			}
			matcher = append(matcher, RegexPattern{Re: re})
		case TextPatternContains: //contains: puts * wildcards around the values, such that the value is matched anywhere in the field.
			m, err := newContainsMatcher(p, lower, noCollapseWS)
			if err != nil {
				return nil, err
			}
			matcher = append(matcher, m)
		case TextPatternSuffix:
			p = handleWhitespace(p, noCollapseWS)
			matcher = append(matcher, SuffixPattern{Token: p, Lowercase: lower, NoCollapseWS: noCollapseWS})
		case TextPatternPrefix:
			p = handleWhitespace(p, noCollapseWS)
			matcher = append(matcher, PrefixPattern{Token: p, Lowercase: lower, NoCollapseWS: noCollapseWS})
		default:
			//no (supported) modifiers, handle globs and regular values
			// Aurora patch: upstream compiled values written as /.../ into a
			// case-sensitive, unanchored regex with the slashes stripped. Sigma has
			// no such syntax (regexes need |re), and real values such as
			// '/bin/bash -c exec 5<>/dev/tcp/' are paths, so they are plain values.
			if mod == TextPatternKeyword {
				//this is a bit hacky, basically if the pattern coming in is a keyword and did not appear
				//to be a regex, always process it as a 'contains' style glob (can appear anywhere...)
				//this is due, I believe, on how keywords are generally handled, where it is likely a random
				//string or event long message that may have additional detail/etc...
				m, err := newContainsMatcher(p, lower, noCollapseWS)
				if err != nil {
					return nil, err
				}
				matcher = append(matcher, m)
			} else if strings.Contains(p, "*") {
				p = handleWhitespace(p, noCollapseWS)
				if isStarOnlyPattern(p) {
					// Aurora patch: only "*" wildcards, so no glob engine is needed.
					matcher = append(matcher, newStarPattern(p, lower, noCollapseWS))
					continue
				}
				//Do NOT call QuoteMeta here as we're assuming the author knows what they're doing...
				p = escapeSigmaForGlob(p)
				if lower {
					p = asciiLower(p)
				}
				globNG, err := glob.Compile(p)
				if err != nil {
					return nil, err
				}
				matcher = append(matcher, GlobPattern{Glob: &globNG, Lowercase: lower, NoCollapseWS: noCollapseWS, literals: globLiterals(p)})
			} else {
				p = handleWhitespace(p, noCollapseWS)
				matcher = append(matcher, ContentPattern{Token: p, Lowercase: lower, NoCollapseWS: noCollapseWS})
			}
		}
	}
	return func() StringMatcher {
		if len(matcher) == 1 {
			return matcher[0]
		}
		if all {
			return StringMatchersConj(matcher).Optimize()
		}
		return StringMatchers(matcher).Optimize()
	}(), nil
}

// StringMatchers holds multiple atomic matchers
// Patterns are meant to be list of possibilities
// thus, objects are joined with logical disjunctions
type StringMatchers []StringMatcher

// StringMatch implements StringMatcher
func (s StringMatchers) StringMatch(msg string) bool {
	for _, m := range s {
		//I thought about a type assertion here for handling whitespace
		//however, as we're dealing with non-pointer types, that may cause
		//some added overhead that we can avoid by just implementing where need to
		if m.StringMatch(msg) {
			return true
		}
	}
	return false
}

// Optimize creates a new StringMatchers slice ordered by matcher type
// First match wins, thus we can optimize by making sure fast string patterns
// are executed first, then globs, and finally slow regular expressions
func (s StringMatchers) Optimize() StringMatchers {
	return optimizeStringMatchers(s)
}

// StringMatchersConj is similar to StringMatcher but elements are joined with
// conjunction, i.e. all patterns must match
// used to implement "all" specifier for selection types
type StringMatchersConj []StringMatcher

// StringMatch implements StringMatcher
func (s StringMatchersConj) StringMatch(msg string) bool {
	for _, m := range s {
		if !m.StringMatch(msg) {
			return false
		}
	}
	return true
}

// Optimize creates a new StringMatchers slice ordered by matcher type
// First match wins, thus we can optimize by making sure fast string patterns
// are executed first, then globs, and finally slow regular expressions
func (s StringMatchersConj) Optimize() StringMatchersConj {
	return optimizeStringMatchers(s)
}

func optimizeStringMatchers(s []StringMatcher) []StringMatcher {
	globs := make([]StringMatcher, 0)
	re := make([]StringMatcher, 0)
	literals := make([]StringMatcher, 0)
	for _, pat := range s {
		switch pat.(type) {
		case ContentPattern, PrefixPattern, SuffixPattern, ContainsPattern, StarPattern:
			literals = append(literals, pat)
		case GlobPattern:
			globs = append(globs, pat)
		case RegexPattern, CIDRPattern:
			re = append(re, pat)
		}
	}
	return append(literals, append(globs, re...)...)
}

// ContentPattern is a token for literal content matching
type ContentPattern struct {
	Token        string
	Lowercase    bool
	NoCollapseWS bool
}

// StringMatch implements StringMatcher
func (c ContentPattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, c.NoCollapseWS)
	if c.Lowercase {
		return asciiEqualFold(msg, c.Token) // no allocation, no Unicode folding
	}
	return msg == c.Token
}

// PrefixPattern is a token for literal content matching
type PrefixPattern struct {
	Token        string
	Lowercase    bool
	NoCollapseWS bool
}

// StringMatch implements StringMatcher
func (c PrefixPattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, c.NoCollapseWS)
	if c.Lowercase {
		return len(msg) >= len(c.Token) && asciiEqualFold(msg[:len(c.Token)], c.Token)
	}
	return strings.HasPrefix(msg, c.Token)
}

// SuffixPattern is a token for literal content matching
type SuffixPattern struct {
	Token        string
	Lowercase    bool
	NoCollapseWS bool
}

// StringMatch implements StringMatcher
func (c SuffixPattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, c.NoCollapseWS)
	if c.Lowercase {
		return len(msg) >= len(c.Token) && asciiEqualFold(msg[len(msg)-len(c.Token):], c.Token)
	}
	return strings.HasSuffix(msg, c.Token)
}

func asciiLowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// asciiEqualFold compares case-insensitively for ASCII letters only. Unicode
// folding (strings.EqualFold) would equate e.g. "ſ" with "s" and let an
// attacker satisfy allow-list filters with a different file name.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerByte(a[i]) != asciiLowerByte(b[i]) {
			return false
		}
	}
	return true
}

// asciiLower lower-cases ASCII letters only, without allocating when there
// is nothing to change.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				b[j] = asciiLowerByte(b[j])
			}
			return string(b)
		}
	}
	return s
}

// newContainsMatcher builds the matcher for a value that may appear anywhere
// in the field: a "|contains" value or a keyword. Aurora patch: a value
// without glob wildcards gets a ContainsPattern, and one with only "*"
// wildcards a StarPattern; both fold case like the other literal matchers.
// Anything else (?, [], {}, backslash escapes) goes through the glob engine as
// before.
func newContainsMatcher(p string, lower, noCollapseWS bool) (StringMatcher, error) {
	p = handleWhitespace(p, noCollapseWS)
	if isLiteralPattern(p) {
		if lower {
			p = asciiLower(p)
		}
		return ContainsPattern{Token: p, Lowercase: lower, NoCollapseWS: noCollapseWS}, nil
	}
	if isStarOnlyPattern(p) {
		return newStarPattern("*"+p+"*", lower, noCollapseWS), nil
	}
	// In this condition, we need to ensure single backslashes, etc... are escaped correctly before throwing the globs on either side
	p = escapeSigmaForGlob(p)
	p = "*" + p + "*"
	if lower {
		p = asciiLower(p)
	}
	globNG, err := glob.Compile(p)
	if err != nil {
		return nil, err
	}
	return GlobPattern{Glob: &globNG, Lowercase: lower, NoCollapseWS: noCollapseWS, literals: globLiterals(p)}, nil
}

// canBypassGlob reports whether a byte-wise matcher gives the same answer as
// the glob engine for p apart from the characters it checks itself. The glob
// engine works on runes and reads an invalid byte of the event as U+FFFD, so a
// value that is not valid UTF-8, or that contains U+FFFD, stays on the glob engine.
func canBypassGlob(p string) bool {
	return utf8.ValidString(p) && !strings.ContainsRune(p, utf8.RuneError)
}

// isLiteralPattern reports whether p has no wildcard and no escape, so it is
// matched as plain text.
func isLiteralPattern(p string) bool {
	return !strings.ContainsAny(p, "*?[]{}\\") && canBypassGlob(p)
}

// isStarOnlyPattern reports whether the only glob feature in p is "*".
func isStarOnlyPattern(p string) bool {
	return !strings.ContainsAny(p, "?[]{}\\") && canBypassGlob(p)
}

// ContainsPattern matches a literal token anywhere in the value. With Lowercase
// it folds ASCII letters only, like ContentPattern, and Token is already lower
// case.
type ContainsPattern struct {
	Token        string
	Lowercase    bool
	NoCollapseWS bool
}

// StringMatch implements StringMatcher
func (c ContainsPattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, c.NoCollapseWS)
	return indexToken(msg, c.Token, c.Lowercase) >= 0
}

// StarPattern matches a value made of literal parts separated by "*", such as
// "*/bin/*sh" or "/tmp/*.sh". Parts are in order and do not overlap. The first
// part must start the value if AnchorStart is set, and the last must end it if
// AnchorEnd is set. With Lowercase it folds ASCII letters only, and Parts are
// already lower case.
type StarPattern struct {
	Parts                  []string
	AnchorStart, AnchorEnd bool
	Lowercase              bool
	NoCollapseWS           bool
}

// newStarPattern splits p, which has no glob feature but "*", into its parts.
func newStarPattern(p string, lower, noCollapseWS bool) StarPattern {
	sp := StarPattern{
		AnchorStart:  !strings.HasPrefix(p, "*"),
		AnchorEnd:    !strings.HasSuffix(p, "*"),
		Lowercase:    lower,
		NoCollapseWS: noCollapseWS,
	}
	for _, part := range strings.Split(p, "*") {
		if part == "" {
			continue
		}
		if lower {
			part = asciiLower(part)
		}
		sp.Parts = append(sp.Parts, part)
	}
	return sp
}

// StringMatch implements StringMatcher
func (s StarPattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, s.NoCollapseWS)
	parts := s.Parts
	if s.AnchorStart && len(parts) > 0 {
		first := parts[0]
		if !hasPrefixToken(msg, first, s.Lowercase) {
			return false
		}
		msg = msg[len(first):]
		parts = parts[1:]
	}
	if s.AnchorEnd && len(parts) > 0 {
		last := parts[len(parts)-1]
		if !hasSuffixToken(msg, last, s.Lowercase) {
			return false
		}
		msg = msg[:len(msg)-len(last)]
		parts = parts[:len(parts)-1]
	}
	for _, part := range parts {
		i := indexToken(msg, part, s.Lowercase)
		if i < 0 {
			return false
		}
		msg = msg[i+len(part):]
	}
	return true
}

// hasPrefixToken, hasSuffixToken and indexToken compare with ASCII-only case
// folding if fold is set. token is already lower case in that case.
func hasPrefixToken(s, token string, fold bool) bool {
	if !fold {
		return strings.HasPrefix(s, token)
	}
	return len(s) >= len(token) && asciiEqualFold(s[:len(token)], token)
}

func hasSuffixToken(s, token string, fold bool) bool {
	if !fold {
		return strings.HasSuffix(s, token)
	}
	return len(s) >= len(token) && asciiEqualFold(s[len(s)-len(token):], token)
}

func indexToken(s, token string, fold bool) int {
	if !fold {
		return strings.Index(s, token)
	}
	n := len(token)
	if n == 0 {
		return 0
	}
	first := token[0]
	for i := 0; i+n <= len(s); i++ {
		if asciiLowerByte(s[i]) != first {
			continue
		}
		j := 1
		for j < n && asciiLowerByte(s[i+j]) == token[j] {
			j++
		}
		if j == n {
			return i
		}
	}
	return -1
}

// CIDRPattern matches an IP address (IPv4, IPv6, IPv4-mapped IPv6, with
// an optional zone or brackets) inside a network.
type CIDRPattern struct {
	Prefix netip.Prefix
}

// StringMatch implements StringMatcher
func (c CIDRPattern) StringMatch(msg string) bool {
	msg = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(msg), "["), "]")
	addr, err := netip.ParseAddr(msg)
	if err != nil {
		return false
	}
	addr = addr.WithZone("")
	if c.Prefix.Addr().Is4() {
		addr = addr.Unmap()
	}
	return c.Prefix.Contains(addr)
}

// RegexPattern is for matching messages with regular expresions
type RegexPattern struct {
	Re *regexp.Regexp
}

// StringMatch implements StringMatcher
func (r RegexPattern) StringMatch(msg string) bool {
	return r.Re.MatchString(msg)
}

// GlobPattern is similar to ContentPattern but allows for asterisk wildcards
type GlobPattern struct {
	Glob         *glob.Glob
	Lowercase    bool // pattern was compiled lower-cased (ASCII)
	NoCollapseWS bool
	// literals are the runs of plain text of the compiled pattern, which every
	// value it matches contains (see globLiterals); Aurora patch, used by
	// Tree.RequiredAtoms.
	literals []string
}

// StringMatch implements StringMatcher
func (g GlobPattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, g.NoCollapseWS)
	if g.Lowercase {
		msg = asciiLower(msg)
	}
	return (*g.Glob).Match(msg)
}

// SimplePattern is a reference type to illustrate StringMatcher
type SimplePattern struct {
	Token        string
	NoCollapseWS bool
}

// StringMatch implements StringMatcher
func (s SimplePattern) StringMatch(msg string) bool {
	msg = handleWhitespace(msg, s.NoCollapseWS)
	return strings.Contains(msg, s.Token)
}

// NumPattern matches on numeric value
type NumPattern struct {
	Val int
}

// NumMatch implements NumMatcher
func (n NumPattern) NumMatch(val int) bool {
	return n.Val == val
}
