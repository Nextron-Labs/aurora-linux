package dnscache

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// label returns a wire label of n copies of c.
func label(n int, c byte) []byte {
	return append([]byte{byte(n)}, bytes.Repeat([]byte{c}, n)...)
}

// labels returns the wire labels of the given lengths, without the root label.
func labels(lens ...int) []byte {
	var b []byte
	for i, n := range lens {
		b = append(b, label(n, 'a'+byte(i))...)
	}
	return b
}

func ptr(off int) []byte { return []byte{0xc0 | byte(off>>8), byte(off)} }

// msgWith returns a header followed by the given parts and the offset at which
// each part starts.
func msgWith(parts ...[]byte) ([]byte, []int) {
	msg := header(1, 0)
	offs := make([]int, len(parts))
	for i, p := range parts {
		offs[i] = len(msg)
		msg = append(msg, p...)
	}
	return msg, offs
}

func TestReadNameLimits(t *testing.T) {
	root := []byte{0}
	cat := func(b ...[]byte) []byte { return slices.Concat(b...) }
	for _, tc := range []struct {
		name  string
		parts [][]byte
		at    int // part to decode
		want  string
		err   error
	}{
		// 1+64+64+64+62 = 255 bytes on the wire: 253 characters.
		{"255 bytes", [][]byte{cat(labels(63, 63, 63, 61), root)}, 0, "", nil},
		{"256 bytes", [][]byte{cat(labels(63, 63, 63, 62), root)}, 0, "", errNameTooLong},
		{"255 bytes across a pointer", [][]byte{cat(labels(63, 61), root), cat(labels(63, 63), ptr(dnsHeaderLen))}, 1, "", nil},
		{"256 bytes across a pointer", [][]byte{cat(labels(63, 62), root), cat(labels(63, 63), ptr(dnsHeaderLen))}, 1, "", errNameTooLong},
		{"63-byte label", [][]byte{cat(label(63, 'x'), root)}, 0, strings.Repeat("x", 63), nil},
		// A length octet of 64 is 0x40, the reserved extended label type.
		{"64-byte label", [][]byte{cat(label(64, 'x'), root)}, 0, "", errBadLabel},
		{"backward pointer", [][]byte{encodeName("Example.COM"), cat(label(3, 'W'), ptr(dnsHeaderLen))}, 1, "www.example.com", nil},
		{"pointer to an earlier label", [][]byte{encodeName("a.example.com"), cat(label(3, 'w'), ptr(dnsHeaderLen+2))}, 1, "www.example.com", nil},
		{"forward pointer", [][]byte{cat(label(1, 'a'), ptr(dnsHeaderLen+3+1)), encodeName("com")}, 0, "", errBadPointer},
		{"self pointer", [][]byte{encodeName("com"), ptr(dnsHeaderLen + 5)}, 1, "", errBadPointer},
		{"pointer to the segment start", [][]byte{encodeName("com"), cat(label(1, 'a'), ptr(dnsHeaderLen+5))}, 1, "", errBadPointer},
		{"pointer into the segment", [][]byte{encodeName("com"), cat(labels(1, 1), ptr(dnsHeaderLen+5+2))}, 1, "", errBadPointer},
		// The second name points back to the first, which points forward to
		// the second.
		{"pointer loop", [][]byte{cat(label(1, 'a'), ptr(dnsHeaderLen+4)), cat(label(1, 'b'), ptr(dnsHeaderLen))}, 1, "", errBadPointer},
		{"pointer into the header", [][]byte{encodeName("com"), ptr(2)}, 1, "", errBadPointer},
		{"truncated label", [][]byte{label(5, 'a')[:4]}, 0, "", errShort},
		{"truncated pointer", [][]byte{encodeName("com"), {0xc0}}, 1, "", errShort},
		{"root", [][]byte{root}, 0, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, offs := msgWith(tc.parts...)
			name, end, err := readName(msg, offs[tc.at])
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if err != nil {
				return
			}
			if tc.want != "" && name != tc.want {
				t.Fatalf("name = %q, want %q", name, tc.want)
			}
			if end != len(msg) {
				t.Fatalf("end = %d, want %d", end, len(msg))
			}
			if wire := len(name) + 2; len(name) > 0 && wire > maxNameLen {
				t.Fatalf("decoded %d bytes", len(name))
			}
		})
	}
}

func TestReadNamePointerChain(t *testing.T) {
	// "com", then pointers that each point at the one before.
	chain := func(n int) ([]byte, int) {
		msg := append(header(1, 0), encodeName("com")...)
		last := dnsHeaderLen
		for i := 0; i < n; i++ {
			at := len(msg)
			msg = append(msg, ptr(last)...)
			last = at
		}
		return msg, last
	}
	msg, last := chain(maxPointers)
	if name, end, err := readName(msg, last); err != nil || name != "com" || end != len(msg) {
		t.Fatalf("%d pointers: %q %d %v", maxPointers, name, end, err)
	}
	msg, last = chain(maxPointers + 1)
	if _, _, err := readName(msg, last); !errors.Is(err, errTooManyPointers) {
		t.Fatalf("%d pointers: err = %v", maxPointers+1, err)
	}
}

func TestReadNameCase(t *testing.T) {
	for in, want := range map[string]string{
		"WWW.Example.Com": "www.example.com",
		"MÜNCHEN.de":      "münchen.de", // not a host name: lowered as Unicode, as before
		"a\xffB.example":  "a�b.example",
	} {
		msg, offs := msgWith(encodeName(in))
		if got, _, err := readName(msg, offs[0]); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
}

func TestParseResponseNameLimits(t *testing.T) {
	a := rr{typeA, 60, []byte{192, 0, 2, 1}}
	q255 := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61)}, ".")
	q256 := q255 + "d"
	if name, ans, err := ParseResponse(response(strings.ToUpper(q255), 0, a)); err != nil || name != q255 || len(ans) != 1 {
		t.Fatalf("255-byte question: %q %v %v", name, ans, err)
	}
	if _, _, err := ParseResponse(response(q256, 0, a)); !errors.Is(err, errNameTooLong) {
		t.Fatalf("256-byte question: err = %v", err)
	}
	for _, msg := range [][]byte{craftedLoop(), craftedLongName()} {
		if _, _, err := ParseResponse(msg); err == nil {
			t.Fatal("crafted response accepted")
		}
	}
	// The question is the first name, so it cannot be compressed.
	msg := append(header(1, 0), ptr(dnsHeaderLen)...)
	if _, _, err := ParseResponse(append(msg, 0, 1, 0, 1)); !errors.Is(err, errBadPointer) {
		t.Fatalf("compressed question: err = %v", err)
	}

	// An answer's owner name is skipped, but must fit in 255 bytes too.
	owner := func(lens ...int) []byte {
		msg := append(header(1, 1), encodeName("x.example")...)
		msg = append(msg, 0, 1, 0, 1)
		msg = append(msg, labels(lens...)...)
		return append(msg, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
	}
	if _, ans, err := ParseResponse(owner(63, 63, 63, 61)); err != nil || len(ans) != 1 {
		t.Fatalf("255-byte owner: %v %v", ans, err)
	}
	if _, _, err := ParseResponse(owner(63, 63, 63, 62)); !errors.Is(err, errNameTooLong) {
		t.Fatalf("256-byte owner: err = %v", err)
	}
}

// realResponse is laid out as resolvers send it: the CNAME target is
// compressed against the question, and the address records' owner is a
// pointer to the CNAME target.
func realResponse() []byte {
	msg := header(1, 3)
	msg = append(msg, encodeName("www.Example.com")...) // at 12; "example.com" at 16
	msg = append(msg, 0, 1, 0, 1)
	msg = append(msg, ptr(dnsHeaderLen)...)
	msg = append(msg, 0, 5, 0, 1, 0, 0, 1, 44, 0, 7)
	target := len(msg)
	msg = append(msg, 4, 'e', 'd', 'g', 'e')
	msg = append(msg, ptr(dnsHeaderLen+4)...) // edge.example.com
	msg = append(msg, ptr(target)...)
	msg = append(msg, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 1)
	v6 := netip.MustParseAddr("2001:db8::1").As16()
	msg = append(msg, ptr(target)...)
	msg = append(msg, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16)
	return append(msg, v6[:]...)
}

func TestParseResponseCompressed(t *testing.T) {
	name, answers, err := ParseResponse(realResponse())
	if err != nil {
		t.Fatal(err)
	}
	want := []Answer{
		{netip.MustParseAddr("198.51.100.1"), 60},
		{netip.MustParseAddr("2001:db8::1"), 30},
	}
	if name != "www.example.com" || !slices.Equal(answers, want) {
		t.Fatalf("%q %+v", name, answers)
	}
}

func TestParseResponseAllocs(t *testing.T) {
	query := response("www.example.com", 0)
	query[2] &^= 0x80
	for name, tc := range map[string]struct {
		msg []byte
		max float64
	}{
		"crafted-loop":      {craftedLoop(), 0},
		"crafted-long-name": {craftedLongName(), 0},
		"query":             {query, 0},
		"normal":            {response("www.Example.com", 0, rr{typeA, 60, []byte{192, 0, 2, 1}}), 2}, // name and answers
	} {
		if got := testing.AllocsPerRun(100, func() { _, _, _ = ParseResponse(tc.msg) }); got > tc.max {
			t.Errorf("%s: %.0f allocations, want at most %.0f", name, got, tc.max)
		}
	}
}

func TestAddResponseLongName(t *testing.T) {
	c := New(0)
	if n := c.AddResponse(craftedLongName()); n != 0 || c.Lookup("192.0.2.1") != "" {
		t.Fatalf("added %d addresses for a 1.4 KB name", n)
	}
}

// FuzzParseResponse checks that the parser does not panic, that what it
// accepts is within the protocol limits, and that it decodes exactly what the
// parser before the limits decoded, rejecting only what breaks them.
func FuzzParseResponse(f *testing.F) {
	cname := append([]byte{3, 'c', 'd', 'n'}, 0xc0, 12)
	for _, seed := range [][]byte{
		response("www.Example.com", 0, rr{typeA, 60, []byte{192, 0, 2, 1}}),
		response("a.example", 0, rr{5, 300, cname}, rr{typeA, 60, []byte{1, 2, 3, 4}}, rr{typeAAAA, 60, make([]byte, 16)}),
		response("nx.example", 3),
		realResponse(),
		craftedLoop(),
		craftedLongName(),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		name, answers, err := ParseResponse(msg)
		oldName, oldAnswers, oldErr := oldParseResponse(msg)
		if err != nil {
			if oldErr == nil && !errors.Is(err, errNameTooLong) && !errors.Is(err, errBadPointer) && !errors.Is(err, errTooManyPointers) {
				t.Fatalf("rejected with %v; the old parser accepted %q %v", err, oldName, oldAnswers)
			}
			return
		}
		if oldErr != nil || name != oldName || !slices.Equal(answers, oldAnswers) {
			t.Fatalf("got %q %v, the old parser %q %v %v", name, answers, oldName, oldAnswers, oldErr)
		}
		if strings.ContainsFunc(name, func(r rune) bool { return 'A' <= r && r <= 'Z' }) {
			t.Fatalf("name %q is not lower-case", name)
		}
		if !strings.ContainsFunc(name, func(r rune) bool { return r >= 0x80 }) && len(name) > maxNameLen-2 {
			t.Fatalf("name of %d bytes", len(name))
		}
	})
}

// oldParseResponse is the parser before the name limits (commit 93a0af9),
// kept as the reference for FuzzParseResponse.
func oldParseResponse(msg []byte) (string, []Answer, error) {
	if len(msg) < dnsHeaderLen {
		return "", nil, errShort
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 || flags&0x000f != 0 {
		return "", nil, errNotResponse
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if qd != 1 {
		return "", nil, errQuestions
	}
	name, off, err := oldReadName(msg, dnsHeaderLen)
	if err != nil {
		return "", nil, err
	}
	off += 4
	if off > len(msg) {
		return "", nil, errShort
	}
	var answers []Answer
	for i := 0; i < an; i++ {
		if off, err = oldSkipName(msg, off); err != nil {
			return "", nil, err
		}
		if off+10 > len(msg) {
			return "", nil, errShort
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		class := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return "", nil, errShort
		}
		rdata := msg[off : off+rdlen]
		off += rdlen
		if class != classIN {
			continue
		}
		switch {
		case rtype == typeA && rdlen == 4:
			answers = append(answers, Answer{Addr: netip.AddrFrom4([4]byte(rdata)), TTL: ttl})
		case rtype == typeAAAA && rdlen == 16:
			answers = append(answers, Answer{Addr: netip.AddrFrom16([16]byte(rdata)).Unmap(), TTL: ttl})
		}
	}
	return name, answers, nil
}

func oldReadName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for jumps := 0; ; {
		if off >= len(msg) {
			return "", 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			if jumps++; jumps > 32 {
				return "", 0, errBadPointer
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errBadLabel
		default:
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

func oldSkipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return 0, errShort
			}
			return off + 2, nil
		case l&0xc0 != 0:
			return 0, errBadLabel
		default:
			off += 1 + l
		}
	}
}
