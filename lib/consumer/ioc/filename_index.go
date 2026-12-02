package ioc

import (
	"cmp"
	"math/bits"
	"regexp/syntax"
	"slices"
	"sync"
	"unicode"
	"unicode/utf8"
)

// filenameIndex avoids running every filename IOC regex on every value.
// Most IOC regexes contain a literal that any match must include (for
// example "\\msdcsvc.dat"). The index finds which of those literals occur in
// a value with one pass over the value's trigrams; only the regexes whose
// literal occurs (plus the few without a usable literal) are evaluated.
// Matching stays exact: the index only skips regexes that cannot match.
//
// Literals are lower-cased ASCII. The value is compared in its folded form
// (see foldForIndex), in which every rune that a literal's rune can match,
// with or without (?i), becomes the literal's byte. That covers non-ASCII
// values, including the two non-ASCII runes that (?i) matches with an ASCII
// letter (U+017F with s, U+212A with k).
type filenameIndex struct {
	// slots is an open-addressing hash table (linear probing, at most a
	// quarter full) from the first 3 bytes of a literal to the literals
	// that start with them.
	slots []trigramSlot
	shift uint32           // 32 - log2(len(slots))
	lits  []indexedLiteral // grouped by trigram
	// always is a bitmap of the entries without a usable literal
	// (alternations with short branches, ...): they are always evaluated.
	always []uint64

	scratch sync.Pool // *indexScratch
}

// trigramSlot holds the literals lits[lo:hi], which start with the trigram
// key. Unused slots have key emptySlot.
type trigramSlot struct{ key, lo, hi uint32 }

// emptySlot is no trigram key: keys use 24 bits.
const emptySlot = 1<<32 - 1

type indexedLiteral struct {
	lit   string // lower-cased ASCII
	entry int
}

func (il indexedLiteral) key() uint32 { return trigramKey(il.lit[0], il.lit[1], il.lit[2]) }

// indexScratch is the per-call working memory of candidates. HandleEvent
// runs on several goroutines, so it comes from a pool.
type indexScratch struct {
	text []byte   // the folded value
	seen []uint64 // candidate bitmap, one bit per entry; zero between calls
	list []int    // the candidates, ascending
}

const (
	minIndexedLiteral = 3
	trigramHashMul    = 0x9E3779B1 // Fibonacci hashing
	// maxPooledText caps the folded-value buffer kept for reuse, so one
	// huge value does not pin its buffer.
	maxPooledText = 1 << 20
)

func newFilenameIndex(entries []filenameIOCEntry) *filenameIndex {
	words := (len(entries) + 63) / 64
	idx := &filenameIndex{always: make([]uint64, words)}
	idx.scratch.New = func() any { return &indexScratch{seen: make([]uint64, words)} }

	for i, e := range entries {
		set := requiredLiterals(e.rawPattern)
		if set == nil {
			idx.always[i>>6] |= 1 << (i & 63)
			continue
		}
		for _, lit := range set {
			idx.lits = append(idx.lits, indexedLiteral{lit: lit, entry: i})
		}
	}
	slices.SortStableFunc(idx.lits, func(a, b indexedLiteral) int { return cmp.Compare(a.key(), b.key()) })
	trigrams := 0
	for i := range idx.lits {
		if i == 0 || idx.lits[i].key() != idx.lits[i-1].key() {
			trigrams++
		}
	}

	// A table at most a quarter full makes most lookups of trigrams that
	// start no literal end at the first slot.
	b := max(6, bits.Len(uint(4*trigrams)))
	idx.shift = uint32(32 - b)
	idx.slots = make([]trigramSlot, 1<<b)
	for h := range idx.slots {
		idx.slots[h].key = emptySlot
	}
	mask := uint32(len(idx.slots) - 1)
	for lo := 0; lo < len(idx.lits); {
		k := idx.lits[lo].key()
		hi := lo + 1
		for hi < len(idx.lits) && idx.lits[hi].key() == k {
			hi++
		}
		h := idx.slot(k)
		for idx.slots[h].key != emptySlot {
			h = (h + 1) & mask
		}
		idx.slots[h] = trigramSlot{key: k, lo: uint32(lo), hi: uint32(hi)}
		lo = hi
	}
	return idx
}

func trigramKey(a, b, c byte) uint32 { return uint32(a) | uint32(b)<<8 | uint32(c)<<16 }

// slot is where the probe for key starts.
func (idx *filenameIndex) slot(key uint32) uint32 { return key * trigramHashMul >> idx.shift }

func (idx *filenameIndex) getScratch() *indexScratch {
	return idx.scratch.Get().(*indexScratch)
}

func (idx *filenameIndex) putScratch(s *indexScratch) {
	if cap(s.text) > maxPooledText {
		s.text = nil
	}
	idx.scratch.Put(s)
}

// candidates returns, in ascending order, the entries that may match
// value. The result lives in s and is valid until the next call with s.
// The cost is linear in the length of value: one hash lookup per byte, a
// literal comparison per literal whose trigram occurs, and a pass over a
// bitmap with one bit per entry.
func (idx *filenameIndex) candidates(value string, s *indexScratch) []int {
	text := foldForIndex(s.text[:0], value)
	s.text = text
	seen := s.seen
	mask := uint32(len(idx.slots) - 1)
	if len(text) >= minIndexedLiteral {
		k := uint32(text[0])<<8 | uint32(text[1])<<16
		for p := 0; p+minIndexedLiteral <= len(text); p++ {
			k = k>>8 | uint32(text[p+2])<<16 // trigramKey(text[p], text[p+1], text[p+2])
			h := idx.slot(k)
			for idx.slots[h].key != k {
				if idx.slots[h].key == emptySlot {
					break
				}
				h = (h + 1) & mask
			}
			sl := idx.slots[h]
			if sl.key != k {
				continue
			}
			for _, il := range idx.lits[sl.lo:sl.hi] {
				if len(il.lit) <= len(text)-p && string(text[p:p+len(il.lit)]) == il.lit {
					seen[il.entry>>6] |= 1 << (il.entry & 63)
				}
			}
		}
	}
	list := s.list[:0]
	for w, set := range seen {
		set |= idx.always[w]
		seen[w] = 0
		for set != 0 {
			list = append(list, w<<6+bits.TrailingZeros64(set))
			set &= set - 1
		}
	}
	s.list = list
	return list
}

// foldForIndex appends to dst the form of value that literals are compared
// with: one byte per rune, decoded as Go's regexp decodes the value. ASCII
// letters are lower-cased; a non-ASCII rune that (?i) matches with an ASCII
// letter becomes that letter in lower case; any other non-ASCII rune, and
// each byte of invalid UTF-8 (which regexp reads as U+FFFD), becomes 0x80,
// which no literal contains.
//
// A literal rune matches a value rune only if both fold to the same byte, so
// every regex match of a literal is a substring match of the literal in the
// folded value. One byte per rune keeps adjacent runes adjacent.
func foldForIndex(dst []byte, value string) []byte {
	dst = slices.Grow(dst, len(value))
	for i := 0; i < len(value); {
		c := value[i]
		if c < utf8.RuneSelf {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			dst = append(dst, c)
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(value[i:])
		dst = append(dst, foldNonASCII(r))
		i += w
	}
	return dst
}

// nonASCIIFold maps a non-ASCII rune to the lower-case ASCII letter in its
// case-folding orbit.
type nonASCIIFold struct {
	r     rune
	ascii byte
}

// nonASCIIFolds lists the non-ASCII runes that Go's (?i) matching (simple
// case folding, unicode.SimpleFold orbits) equates with an ASCII byte. In
// Unicode 15 these are U+017F (long s) and U+212A (Kelvin sign); the list
// is derived from the unicode tables rather than written down.
var nonASCIIFolds = func() []nonASCIIFold {
	var out []nonASCIIFold
	for c := rune(0); c < utf8.RuneSelf; c++ {
		for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
			if f >= utf8.RuneSelf {
				out = append(out, nonASCIIFold{r: f, ascii: byte(unicode.ToLower(c))})
			}
		}
	}
	slices.SortFunc(out, func(a, b nonASCIIFold) int { return cmp.Compare(a.r, b.r) })
	return slices.CompactFunc(out, func(a, b nonASCIIFold) bool { return a.r == b.r })
}()

func foldNonASCII(r rune) byte {
	for _, f := range nonASCIIFolds {
		if f.r == r {
			return f.ascii
		}
	}
	return 0x80
}

// requiredLiterals returns lower-cased ASCII literals such that every match
// of pattern contains at least one of them (compared in folded form, see
// foldForIndex), or nil if no such set with members of at least
// minIndexedLiteral bytes can be derived. Lower-casing makes the set usable
// for both case-sensitive and (?i) patterns (a superset check; the regex
// decides).
func requiredLiterals(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	set := literalSet(re.Simplify())
	if minLen(set) < minIndexedLiteral {
		return nil
	}
	out := make([]string, 0, len(set))
	for _, l := range set {
		out = append(out, asciiLower(l))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// requiredLiteral is the single-literal form (tests, diagnostics).
func requiredLiteral(pattern string) string {
	if l := requiredLiterals(pattern); len(l) == 1 {
		return l[0]
	}
	return ""
}

const maxLiteralSet = 16

// literalSet returns ASCII strings such that any match of re contains one
// of them (nil: unknown).
func literalSet(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{longestASCIIRun(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return literalSet(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalSet(re.Sub[0])
		}
	case syntax.OpAlternate:
		var out []string
		for _, s := range re.Sub {
			l := literalSet(s)
			if l == nil {
				return nil
			}
			out = append(out, l...)
		}
		if len(out) > maxLiteralSet {
			return nil
		}
		return out
	case syntax.OpConcat:
		var best []string
		for _, s := range re.Sub {
			if l := literalSet(s); l != nil && minLen(l) > minLen(best) {
				best = l
			}
		}
		return best
	}
	return nil
}

// longestASCIIRun returns the longest run of ASCII runes in a literal. Any
// match of the literal contains a match of the run, so it is a required
// literal too. Under (?i) the parser stores a literal rune as the smallest
// rune of its folding orbit, so a rune that folds with an ASCII letter
// (U+017F, U+212A) is stored as that ASCII letter.
func longestASCIIRun(runes []rune) string {
	var best, cur []rune
	for _, r := range runes {
		if r >= utf8.RuneSelf {
			cur = cur[:0]
			continue
		}
		cur = append(cur, r)
		if len(cur) > len(best) {
			best = append(best[:0], cur...)
		}
	}
	return string(best)
}

func minLen(set []string) int {
	if len(set) == 0 {
		return 0
	}
	m := len(set[0])
	for _, s := range set[1:] {
		m = min(m, len(s))
	}
	return m
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}
