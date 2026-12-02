package ioc

import (
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	log "github.com/sirupsen/logrus"
)

const realFilenameIOCs = "../../../resources/iocs/filename-iocs.txt"

func longExecEvent() *testEvent {
	f := enrichment.DataFieldsMap{}
	f.AddField("Image", "/usr/bin/bash")
	f.AddField("ParentImage", "/usr/lib/systemd/systemd")
	f.AddField("CommandLine", "/bin/bash -c source /home/user/.cache/snapshot.sh 2>/dev/null || true && "+
		strings.Repeat("eval 'cd /home/user/project; go build ./... && go vet ./...' ", 30))
	f.AddField("ParentCommandLine", "/usr/lib/systemd/systemd --user")
	return &testEvent{fields: f}
}

func loadRealFilenameIOCs(tb testing.TB) []filenameIOCEntry {
	tb.Helper()
	entries, _, err := loadFilenameIOCs(realFilenameIOCs, true)
	if err != nil {
		tb.Fatal(err)
	}
	return entries
}

func (idx *filenameIndex) alwaysCount() int {
	n := 0
	for _, w := range idx.always {
		n += bits.OnesCount64(w)
	}
	return n
}

// The index may only skip regexes that cannot match.
func TestFilenameIndexNeverSkipsAMatch(t *testing.T) {
	entries := loadRealFilenameIOCs(t)
	idx := newFilenameIndex(entries)
	s := idx.getScratch()
	isCand := func(v string, i int) bool {
		return slices.Contains(idx.candidates(v, s), i)
	}
	// Per entry: values built around its literal, in several casings.
	checked := 0
	for i, e := range entries {
		for _, lit := range requiredLiterals(e.rawPattern) {
			for _, v := range []string{lit, "/x/" + strings.ToUpper(lit), "C:\\" + lit + ".exe", "/tmp/" + lit} {
				if e.pattern.MatchString(v) {
					checked++
					if !isCand(v, i) {
						t.Fatalf("entry %d %q matches %q but is not a candidate", i, e.rawPattern, v)
					}
				}
			}
		}
	}
	// Realistic values against every entry.
	values := []string{
		longExecEvent().Value("CommandLine").String,
		`C:\Windows\System32\svcstat.exe`, `\Windows\System32\wshnetc.dll`, `/tmp/shell.txt`, `/TMP/SHELL.TXT`,
		`C:\a.exe`, `C:\Users\bob\x.exe`, `\svchöst.exe`, "naïve\\msdcsvc.dat",
	}
	for _, v := range values {
		for i, e := range entries {
			if e.pattern.MatchString(v) {
				checked++
				if !isCand(v, i) {
					t.Fatalf("entry %d %q matches %q but is not a candidate", i, e.rawPattern, v)
				}
			}
		}
	}
	if checked < len(entries)/2 {
		t.Fatalf("only %d positive cases exercised", checked)
	}
	if n := idx.alwaysCount(); n > len(entries)/50 {
		t.Fatalf("%d of %d entries have no literal: index ineffective", n, len(entries))
	}
}

// Values with non-ASCII characters go through the index like ASCII ones
// instead of being checked against every entry.
func TestFilenameIndexNonASCIIValuesUseIndex(t *testing.T) {
	entries := loadRealFilenameIOCs(t)
	idx := newFilenameIndex(entries)
	s := idx.getScratch()
	for _, v := range []string{
		"/home/jürgen/Dokumente/Bericht.pdf",
		"/srv/共享/报告.docx",
		"/tmp/\xff\xfe invalid",
		"/usr/bin/python3 -c 'print(\"naïve\")' " + strings.Repeat("--opt=é ", 500),
		benchCommandLine(32<<10, true),
	} {
		if n := len(idx.candidates(v, s)); n > len(entries)/100 {
			t.Errorf("%d of %d entries are candidates for %.40q: index not used", n, len(entries), v)
		}
	}
	// \svchöst.exe is an IOC; its value has a non-ASCII rune too.
	var want []int
	for i, e := range entries {
		if e.pattern.MatchString(`C:\Windows\svchöst.exe`) {
			want = append(want, i)
		}
	}
	if len(want) == 0 {
		t.Fatal(`no bundled IOC matches \svchöst.exe any more; pick another example`)
	}
	for _, i := range want {
		if !slices.Contains(idx.candidates(`C:\Windows\svchöst.exe`, s), i) {
			t.Errorf("entry %d %q matches but is not a candidate", i, entries[i].rawPattern)
		}
	}
}

func TestRequiredLiteral(t *testing.T) {
	for pat, want := range map[string]string{
		`\\msdcsvc\.dat`:            `\msdcsvc.dat`,
		`(?i)/TMP/Shell\.txt`:       `/tmp/shell.txt`,
		`\\Windows\\(a|b)\\x\.exe$`: `\windows\`,
		`(foo|bar)`:                 ``, // two literals: see TestRequiredLiteralSets
		`(abcd)+x`:                  `abcd`,
		`a?bcd`:                     `bcd`,
		// Non-ASCII literal runes: the longest ASCII run is required too.
		`\\svchöst\.exe`:      `st.exe`,
		`(?i)\\svchöst\.exe`:  `st.exe`,
		`\\svchost\x{17F}x`:   `\svchost`,
		`(?i)\\\x{17F}vchost`: `\svchost`, // (?i) stores U+017F as 'S'
		`(?i)\\\x{212A}ey`:    `\key`,     // and U+212A as 'K'
		`\x{FFFD}payload`:     `payload`,
		`öäü`:                 ``,
	} {
		if got := requiredLiteral(pat); got != want {
			t.Errorf("requiredLiteral(%q) = %q, want %q", pat, got, want)
		}
	}
}

func TestRequiredLiteralSets(t *testing.T) {
	for pat, want := range map[string][]string{
		`\\[0-9]\.(exe|dll)$`:                    []string{"dll", "exe"},
		`(?i)\\(Users|Documents and Settings)\\`: []string{"documents and settings", "users"},
		`(a|bcd)`:                                nil, // "a" is too short to index
		`\\[0-9]{8,20}\.(aspx|asp|jsp)`:          []string{"asp", "jsp"},
		`(ö|abcd)`:                               nil, // "ö" has no ASCII run
	} {
		if got := requiredLiterals(pat); !slices.Equal(got, want) {
			t.Errorf("requiredLiterals(%q) = %q, want %q", pat, got, want)
		}
	}
}

// foldForIndex must map every rune to the byte of the ASCII letter its
// (?i) folding orbit contains, checked against unicode.SimpleFold for every
// rune, not against a hand-written list.
func TestFoldForIndexMatchesSimpleFold(t *testing.T) {
	var crossing []string
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue // surrogates: not encodable
		}
		want := byte(0x80)
		if r < utf8.RuneSelf {
			want = byte(unicode.ToLower(r))
		} else {
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				if f < utf8.RuneSelf {
					want = byte(unicode.ToLower(f))
					crossing = append(crossing, fmt.Sprintf("%U->%c", r, want))
					break
				}
			}
		}
		got := foldForIndex(nil, string(r))
		if len(got) != 1 || got[0] != want {
			t.Fatalf("foldForIndex(%U) = %q, want %q", r, got, want)
		}
	}
	// The runes behind the old fallback for non-ASCII values. In Go 1.26
	// (Unicode 15) these two are all there are.
	t.Logf("non-ASCII runes folding with ASCII: %v", crossing)
	for _, r := range []rune{0x17F, 0x212A} {
		if foldNonASCII(r) >= utf8.RuneSelf {
			t.Errorf("%U should fold to ASCII", r)
		}
	}

	// Invalid UTF-8: regexp reads each bad byte as U+FFFD, width 1.
	for in, want := range map[string]string{
		"\xff":               "\x80",
		"\xc3(":              "\x80(",
		"\xe2\x84k":          "\x80\x80k",                // truncated U+212A
		"\xe2\x84\xaaEY":     "key",                      // U+212A
		"\xc5\xbfVCHOST":     "svchost",                  // U+017F
		"\xc1\x81":           "\x80\x80",                 // overlong 'A'
		"Grüße/\xed\xa0\x80": "gr\x80\x80e/\x80\x80\x80", // surrogate half
	} {
		if got := string(foldForIndex(nil, in)); got != want {
			t.Errorf("foldForIndex(%q) = %q, want %q", in, got, want)
		}
	}
}

// Collecting candidates reuses the scratch buffers: no allocation per value,
// however long.
func TestFilenameIndexCandidatesDoNotAllocate(t *testing.T) {
	idx := newFilenameIndex(loadRealFilenameIOCs(t))
	s := idx.getScratch()
	values := []string{benchCommandLine(32<<10, false), benchCommandLine(32<<10, true), `C:\Windows\svchöst.exe`}
	for _, v := range values {
		idx.candidates(v, s) // grows the buffers
	}
	allocs := testing.AllocsPerRun(20, func() {
		for _, v := range values {
			idx.candidates(v, s)
		}
	})
	if allocs != 0 {
		t.Fatalf("candidates allocates %.1f times per run", allocs)
	}
}

// syntheticFilenameIOCs exercise case folding, non-ASCII literals, invalid
// UTF-8 and alternations.
const syntheticFilenameIOCs = `(?i)\\keylogger\.exe;80
(?i)/tmp/\.ssh-agent-[a-z]{4}$;70
(?i)passwords?\.txt;60
\\Windows\\System32\\svchost\.exe;50
(?i)\\svchöst\.exe;90
\\svch\x{17F}st\.exe;90
(?i)\\\x{212A}ernel32\.sys;85
\x{FFFD}payload\.bin;75
(?i)(mimikatz|kiwi|sekurlsa)\.(exe|dll|ps1);95
(?i)^/dev/shm/[a-z]{6}$;65
\.(sh|py)$;30
[sS][kK]ype\.exe;40
(?i)\bnc\.exe\b;55
(?i)STEALER;80
Kas[kK]ad;50
(?i)ſſh-keys;60
(?i)/home/[^/]+/\.config/autostart/[^/]+\.desktop$;45
`

func TestFilenameIndexDifferential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.txt")
	if err := os.WriteFile(path, []byte(syntheticFilenameIOCs), 0o600); err != nil {
		t.Fatal(err)
	}
	synthetic, skipped, err := loadFilenameIOCs(path, true)
	if err != nil || skipped != 0 {
		t.Fatalf("synthetic IOCs: err=%v skipped=%d", err, skipped)
	}
	t.Run("synthetic", func(t *testing.T) {
		differential(t, synthetic, differentialParams{perEntry: 200, fullEvery: 1, noise: 2000})
	})
	// Evaluating all 3732 bundled regexes per value is slow under -race,
	// so each generated value is checked against the entry it was generated
	// from, and every 40th value and all noise values against every entry.
	t.Run("bundled", func(t *testing.T) {
		differential(t, loadRealFilenameIOCs(t), differentialParams{perEntry: 2, fullEvery: 40, noise: 250})
	})
}

type differentialParams struct {
	perEntry  int // values generated from each entry's regex, each also mutated
	fullEvery int // compare with every entry for every n-th generated value
	noise     int // unrelated values, compared with every entry
}

// differential generates values from each entry's regex (case-varied,
// with U+017F/U+212A swapped in, wrapped in and broken up by multi-byte
// and invalid UTF-8) plus unrelated values, and checks that filtering by
// the index finds exactly the entries that evaluating the regexes finds.
func differential(t *testing.T, entries []filenameIOCEntry, p differentialParams) {
	idx := newFilenameIndex(entries)
	s := idx.getScratch()
	rng := rand.New(rand.NewPCG(20261202, uint64(len(entries))))

	var stats struct{ values, full, positive, special, invalid, multibyte int }
	// check compares the index with the regex of entry src, or with every
	// entry's regex if src < 0.
	check := func(v string, src int) {
		stats.values++
		cands := idx.candidates(v, s)
		var want, got []int
		for i := range entries {
			if src >= 0 && i != src {
				continue
			}
			if entries[i].pattern.MatchString(v) {
				want = append(want, i)
				if slices.Contains(cands, i) {
					got = append(got, i)
				}
			}
		}
		if src < 0 {
			stats.full++
		}
		if !slices.Equal(want, got) {
			for _, i := range want {
				if !slices.Contains(got, i) {
					t.Errorf("value %q: entry %d %q matches but the index skipped it", v, i, entries[i].rawPattern)
				}
			}
			t.FailNow()
		}
		if len(want) == 0 {
			return
		}
		stats.positive++
		if strings.ContainsRune(v, 0x17F) || strings.ContainsRune(v, 0x212A) {
			stats.special++
		}
		if !utf8.ValidString(v) {
			stats.invalid++
		}
		if !isASCIIString(v) {
			stats.multibyte++
		}
	}

	n := 0
	for i, e := range entries {
		re, err := syntax.Parse(e.rawPattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		for range p.perEntry {
			var sb strings.Builder
			genMatch(rng, re, &sb)
			core := sb.String()
			for _, v := range []string{core, mutate(rng, core)} {
				if n++; n%p.fullEvery == 0 {
					check(v, -1)
				} else {
					check(v, i)
				}
			}
		}
	}
	for range p.noise {
		check(mutate(rng, randomNoise(rng, 1+rng.IntN(80))), -1)
	}

	t.Logf("%d values (%d against every entry), %d matched: %d with U+017F/U+212A, %d with invalid UTF-8, %d non-ASCII",
		stats.values, stats.full, stats.positive, stats.special, stats.invalid, stats.multibyte)
	if stats.positive < stats.values/4 || stats.special == 0 || stats.invalid == 0 || stats.multibyte == 0 {
		t.Fatalf("generated values exercise too few matches: %+v", stats)
	}
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// interestingRunes are drawn for "any character" and wide classes.
var interestingRunes = []rune{'a', 'Z', '0', '/', '\\', '.', '-', ' ', 's', 'S', 'k', 'K', 0x17F, 0x212A, 'é', 'Ö', 'ß', '中', '😀', 0xFFFD}

// genMatch writes a string that re usually matches (anchors and word
// boundaries are ignored), choosing among case-folding variants of (?i)
// literal runes.
func genMatch(rng *rand.Rand, re *syntax.Regexp, sb *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				orbit := []rune{r}
				for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
					orbit = append(orbit, f)
				}
				r = orbit[rng.IntN(len(orbit))]
			}
			sb.WriteRune(r)
		}
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return
		}
		for range 4 { // prefer an interesting rune inside the class
			c := interestingRunes[rng.IntN(len(interestingRunes))]
			if inClass(re.Rune, c) {
				sb.WriteRune(c)
				return
			}
		}
		k := 2 * rng.IntN(len(re.Rune)/2)
		lo, hi := re.Rune[k], re.Rune[k+1]
		sb.WriteRune(lo + rng.Int32N(min(hi-lo, 64)+1))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		sb.WriteRune(interestingRunes[rng.IntN(len(interestingRunes))])
	case syntax.OpCapture:
		genMatch(rng, re.Sub[0], sb)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		lo, hi := 0, 2
		switch re.Op {
		case syntax.OpPlus:
			lo, hi = 1, 3
		case syntax.OpQuest:
			lo, hi = 0, 1
		case syntax.OpRepeat:
			lo, hi = re.Min, re.Min+2
			if re.Max >= 0 {
				hi = min(hi, re.Max)
			}
		}
		for range lo + rng.IntN(hi-lo+1) {
			genMatch(rng, re.Sub[0], sb)
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			genMatch(rng, sub, sb)
		}
	case syntax.OpAlternate:
		genMatch(rng, re.Sub[rng.IntN(len(re.Sub))], sb)
	}
}

func inClass(ranges []rune, r rune) bool {
	for k := 0; k+1 < len(ranges); k += 2 {
		if ranges[k] <= r && r <= ranges[k+1] {
			return true
		}
	}
	return false
}

var noiseParts = []string{
	"", "/tmp/", "/home/jürgen/", "C:\\Users\\Bob\\", "naïve ", "中文/", "😀",
	"\xff", "\xc3", "\xe2\x84", "\xc5", "\xc1\x81", "\xed\xa0\x80",
	"ſ", "K", "é", "S", "k", "\\", ".exe", " ",
}

func randomNoise(rng *rand.Rand, n int) string {
	var sb strings.Builder
	for sb.Len() < n {
		if rng.IntN(3) == 0 {
			sb.WriteString(noiseParts[rng.IntN(len(noiseParts))])
		} else {
			sb.WriteByte(byte(' ' + rng.IntN(95)))
		}
	}
	return sb.String()
}

// mutate flips the case of ASCII letters, swaps s/k for U+017F/U+212A,
// wraps the value in noise and sometimes inserts noise inside it.
func mutate(rng *rand.Rand, v string) string {
	var sb strings.Builder
	sb.WriteString(randomNoise(rng, rng.IntN(12)))
	insertAt := -1
	if rng.IntN(4) == 0 && len(v) > 0 {
		insertAt = rng.IntN(len(v))
	}
	for i, r := range v {
		if i == insertAt {
			sb.WriteString(noiseParts[rng.IntN(len(noiseParts))])
		}
		switch x := rng.IntN(6); {
		case x == 0 && (r == 's' || r == 'S'):
			r = 0x17F
		case x == 0 && (r == 'k' || r == 'K'):
			r = 0x212A
		case x == 1 && r < utf8.RuneSelf:
			if unicode.IsUpper(r) {
				r = unicode.ToLower(r)
			} else {
				r = unicode.ToUpper(r)
			}
		}
		if r == utf8.RuneError && !strings.HasPrefix(v[i:], "\uFFFD") {
			sb.WriteByte(v[i]) // keep invalid bytes as they are
			continue
		}
		sb.WriteRune(r)
	}
	sb.WriteString(randomNoise(rng, rng.IntN(12)))
	return sb.String()
}

// End to end: a non-ASCII value matching a (?i) IOC through U+212A is
// reported once.
func TestHandleEventNonASCIIMatch(t *testing.T) {
	dir := t.TempDir()
	path, c2Path := filepath.Join(dir, "filename-iocs.txt"), filepath.Join(dir, "c2-iocs.txt")
	if err := os.WriteFile(path, []byte(syntheticFilenameIOCs), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c2Path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logger, out := testLogger()
	c := New(Config{FilenameIOCPath: path, C2IOCPath: c2Path, Logger: logger})
	if err := c.Initialize(); err != nil {
		t.Fatal(err)
	}
	f := enrichment.DataFieldsMap{}
	f.AddField("TargetFilename", "C:\\Users\\Jürgen\\AppData\\\u212Aeylogger.exe")
	if err := c.HandleEvent(&testEvent{fields: f}); err != nil {
		t.Fatal(err)
	}
	lines := decodeJSONLines(t, out)
	var regexes []string
	for _, l := range lines {
		if l["ioc_type"] == "filename" {
			regexes = append(regexes, fmt.Sprint(l["ioc_regex"]))
		}
	}
	if !slices.Equal(regexes, []string{`(?i)\\keylogger\.exe`}) {
		t.Fatalf("IOC matches = %q, want the keylogger entry once", regexes)
	}
}

func BenchmarkFilenameIOCsLongExecEvent(b *testing.B) {
	c := &Consumer{filenameEntries: loadRealFilenameIOCs(b)}
	ev := longExecEvent()
	_ = c.HandleEvent(ev) // builds the index
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.HandleEvent(ev)
	}
}

// benchCommandLine returns a command line of n bytes that matches no
// bundled IOC. With nonASCII set, one argument contains an "é".
func benchCommandLine(n int, nonASCII bool) string {
	var sb strings.Builder
	sb.WriteString("/usr/bin/rsync -a --delete")
	for i := 0; sb.Len() < n; i++ {
		// "com" and "exe" are literals of bundled IOCs.
		fmt.Fprintf(&sb, " /home/user/Projects/report-%04d/Data_%d.csv --url=https://cdn.example.com/v%d/exec", i, i*7, i)
	}
	s := sb.String()[:n]
	if nonASCII {
		s = s[:n/2] + "é" + s[n/2+2:]
	}
	return s
}

// benchFileEvent has a 52-byte TargetFilename.
func benchFileEvent(nonASCII bool) *testEvent {
	name := "/home/user/Documents/2026/quarterly-report-final.pdf"
	if nonASCII {
		name = "/home/user/Documents/2026/quarterly-réport-final.pdf"
	}
	f := enrichment.DataFieldsMap{}
	f.AddField("Image", "/usr/bin/cp")
	f.AddField("TargetFilename", name)
	return &testEvent{fields: f}
}

func benchExecEvent(n int, nonASCII bool) *testEvent {
	f := enrichment.DataFieldsMap{}
	f.AddField("Image", "/usr/bin/rsync")
	f.AddField("ParentImage", "/usr/bin/bash")
	f.AddField("CommandLine", benchCommandLine(n, nonASCII))
	f.AddField("ParentCommandLine", "/bin/bash -c "+benchCommandLine(n, nonASCII))
	return &testEvent{fields: f}
}

// BenchmarkFilenameIOCs measures HandleEvent against the bundled filename
// IOCs for ASCII values and for values with one non-ASCII character.
func BenchmarkFilenameIOCs(b *testing.B) {
	entries := loadRealFilenameIOCs(b)
	logger := log.New()
	logger.SetOutput(io.Discard)
	for _, bc := range []struct {
		name string
		ev   *testEvent
	}{
		{"file_50B_ascii", benchFileEvent(false)},
		{"file_50B_utf8", benchFileEvent(true)},
		{"exec_4KB_ascii", benchExecEvent(4<<10, false)},
		{"exec_4KB_utf8", benchExecEvent(4<<10, true)},
		{"exec_32KB_ascii", benchExecEvent(32<<10, false)},
		{"exec_32KB_utf8", benchExecEvent(32<<10, true)},
	} {
		b.Run(bc.name, func(b *testing.B) {
			c := &Consumer{filenameEntries: entries, logger: logger}
			_ = c.HandleEvent(bc.ev) // builds the index
			if m := c.Matches(); m != 0 {
				b.Fatalf("benchmark event matches %d IOCs; it should match none", m)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = c.HandleEvent(bc.ev)
			}
		})
	}
}

// BenchmarkFilenameIndexCandidates measures candidate collection alone on
// one command line; MB/s should not drop with the length.
func BenchmarkFilenameIndexCandidates(b *testing.B) {
	idx := newFilenameIndex(loadRealFilenameIOCs(b))
	s := idx.getScratch()
	for _, size := range []int{4 << 10, 32 << 10} {
		for _, nonASCII := range []bool{false, true} {
			v := benchCommandLine(size, nonASCII)
			b.Run(fmt.Sprintf("%dKB_utf8=%v", size>>10, nonASCII), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(v)))
				for i := 0; i < b.N; i++ {
					idx.candidates(v, s)
				}
			})
		}
	}
}
