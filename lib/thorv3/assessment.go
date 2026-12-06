package thorv3

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/NextronSystems/jsonlog"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
)

const (
	// MaxReasons is the most reasons one assessment lists. The total stays in
	// reason_count and a "truncated" issue marks the cut.
	MaxReasons = 10
	// MaxMatchesPerReason is the most matched strings one reason lists.
	MaxMatchesPerReason = 30
	// MaxMatchRunes is the longest matched value or context kept.
	MaxMatchRunes = 256
)

// assessment builds the THOR assessment for a payload. meta carries the
// event's identity; its level is set from the score.
func assessment(p *Payload, meta thorlog.LogEventMetadata) *thorlog.Assessment {
	at := p.EventTime
	if at.IsZero() {
		at = meta.Time
	}
	subj := buildSubject(p.EventID, p.Fields, at)

	// The score of an assessment is always between 0 and 100.
	score := p.Score
	if score < 0 {
		score = 0
	} else if score > 100 {
		score = 100
	}

	a := thorlog.NewAssessment(subj.obj, p.Message)
	meta.Lvl = LevelForScore(score)
	a.Meta = meta
	a.Score = int64(score)
	a.Ancestors = subj.ancestors

	reasons := p.Reasons
	if len(reasons) > MaxReasons {
		reasons = reasons[:MaxReasons]
	}
	// cut[i][j] is true when the value of match j of reason i was shortened.
	cut := make([][]bool, len(reasons))
	dropped := make([]int, len(reasons)) // matched strings beyond MaxMatchesPerReason
	a.Reasons = make([]thorlog.Reason, 0, len(reasons))
	for i, r := range reasons {
		var matches thorlog.MatchStrings
		matches, cut[i] = matchStrings(subj, r.Matches)
		if len(r.Matches) > MaxMatchesPerReason {
			dropped[i] = len(r.Matches)
		}
		a.Reasons = append(a.Reasons, thorlog.NewReason(r.Summary, signature(r.Signature), matches))
	}
	if len(p.Reasons) > 0 {
		a.ReasonCount = len(p.Reasons)
	}

	// Issues point at fields of a, so they are added once a.Reasons is final.
	if len(p.Reasons) > MaxReasons {
		a.Issues = append(a.Issues, thorlog.Issue{
			Affected:    jsonlog.NewReference(a, &a.Reasons),
			Category:    thorlog.IssueCategoryTruncated,
			Description: "Removed some reasons (originally " + strconv.Itoa(len(p.Reasons)) + ")",
		})
	}
	// One issue per reason and kind of truncation, however many values it hit.
	for i := range a.Reasons {
		matched := jsonlog.NewReference(a, &a.Reasons[i].StringMatches)
		if dropped[i] > 0 {
			a.Issues = append(a.Issues, thorlog.Issue{
				Affected:    matched,
				Category:    thorlog.IssueCategoryTruncated,
				Description: "Removed some matched strings (originally " + strconv.Itoa(dropped[i]) + ")",
			})
		}
		if n := countTrue(cut[i]); n > 0 {
			a.Issues = append(a.Issues, thorlog.Issue{
				Affected:    matched,
				Category:    thorlog.IssueCategoryTruncated,
				Description: "Cut " + strconv.Itoa(n) + " matched values to " + strconv.Itoa(MaxMatchRunes) + " characters",
			})
		}
	}
	return a
}

func countTrue(flags []bool) (n int) {
	for _, f := range flags {
		if f {
			n++
		}
	}
	return n
}

func signature(s Signature) thorlog.Signature {
	// Aurora's rules and IOC files are supplied by the user.
	origin := thorlog.Custom
	if s.Internal {
		origin = thorlog.Internal
	}
	return thorlog.Signature{
		Score:           int64(s.Score),
		Ref:             s.Refs,
		Type:            origin,
		Class:           thorlog.Sigclass(s.Class),
		Date:            s.Date,
		Tags:            s.Tags,
		Rulename:        s.Rulename,
		LongDescription: s.Description,
		Author:          s.Author,
		RuleId:          s.ID,
		FalsePositives:  s.FalsePositives,
	}
}

// matchStrings renders matches as THOR match strings. When the signature's
// pattern is a plain token found in the value, the token is the matched data,
// its byte offset in the value the offset, and the value around it the context;
// otherwise the whole value is the matched data. The token is searched in the
// whole value, so a match far into a long command line keeps its evidence;
// only the context is cut to MaxMatchRunes characters around it.
func matchStrings(subj subject, matches []Match) (thorlog.MatchStrings, []bool) {
	if len(matches) > MaxMatchesPerReason {
		matches = matches[:MaxMatchesPerReason]
	}
	out := make(thorlog.MatchStrings, 0, len(matches))
	cut := make([]bool, 0, len(matches))
	for _, m := range matches {
		var ms thorlog.MatchString
		var valueCut bool
		idx := -1
		if m.Pattern != "" {
			idx = indexFold(m.Value, m.Pattern)
		}
		if idx >= 0 {
			end := idx + len(m.Pattern)
			token, tokenCut := truncateRunes(m.Value[idx:end], MaxMatchRunes)
			ms.Match = thorlog.EncodeString(token)
			valueCut = tokenCut
			if token != m.Value {
				var context string
				context, valueCut = contextWindow(m.Value, idx, end, MaxMatchRunes)
				ctx := thorlog.EncodeString(context)
				ms.Context = &ctx
				off := uint64(idx)
				ms.Offset = &off
			}
		} else {
			value, c := truncateRunes(m.Value, MaxMatchRunes)
			ms.Match = thorlog.EncodeString(value)
			valueCut = c
		}
		if ptr := subj.field(m.Field); ptr != nil {
			ms.Field = reference(subj.obj, ptr)
		}
		out = append(out, ms)
		cut = append(cut, valueCut)
	}
	return out, cut
}

// indexFold returns the byte offset of token in value, ignoring case, or -1.
// Sigma matches case-insensitively. Lower-casing can change the length of
// non-ASCII text, so only strings whose length it keeps are searched.
func indexFold(value, token string) int {
	lv, lt := strings.ToLower(value), strings.ToLower(token)
	if len(lv) != len(value) || len(lt) != len(token) {
		return strings.Index(value, token)
	}
	return strings.Index(lv, lt)
}

// contextWindow returns at most limit characters of s around s[start:end],
// split as evenly as the ends of s allow, and reports whether it left any of s
// out. A match longer than limit gives its first limit characters.
func contextWindow(s string, start, end, limit int) (string, bool) {
	match := utf8.RuneCountInString(s[start:end])
	if match >= limit {
		w, _ := truncateRunes(s[start:], limit)
		return w, len(w) < len(s)
	}
	budget := limit - match
	before := utf8.RuneCountInString(s[:start])
	after := utf8.RuneCountInString(s[end:])
	b := min(budget/2, before)
	a := min(budget-b, after)
	b = min(budget-a, before) // the end of s gives back what it cannot use
	from := start
	for i := 0; i < b; i++ {
		_, size := utf8.DecodeLastRuneInString(s[:from])
		from -= size
	}
	to := end
	for i := 0; i < a; i++ {
		_, size := utf8.DecodeRuneInString(s[to:])
		to += size
	}
	return s[from:to], from > 0 || to < len(s)
}

// truncateRunes shortens s to at most limit characters and reports whether it did.
func truncateRunes(s string, limit int) (string, bool) {
	n := 0
	for i := range s {
		if n == limit {
			return s[:i], true
		}
		n++
	}
	return s, false
}

// reference returns a reference to ptr within obj, or nil if ptr is not part
// of obj. The library panics on such a pointer when the event is encoded, and a
// broken mapping must cost one match's field, not crash the agent.
func reference(obj jsonlog.Object, ptr any) (ref *jsonlog.Reference) {
	defer func() {
		if recover() != nil {
			ref = nil
		}
	}()
	r := jsonlog.NewReference(obj, ptr)
	if r.ToJsonPointer() == nil {
		return nil
	}
	return r
}
