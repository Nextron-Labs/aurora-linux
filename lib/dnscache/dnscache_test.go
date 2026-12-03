package dnscache

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// response builds a DNS response for qname with the given answer records.
// Answer owner names are compression pointers to the question (offset 12) or,
// for records after a CNAME, to the CNAME's target.
type rr struct {
	typ   uint16
	ttl   uint32
	rdata []byte
}

func response(qname string, rcode uint16, answers ...rr) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180|rcode)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(answers)))
	msg = append(msg, encodeName(qname)...)
	msg = append(msg, 0, 1, 0, 1) // A, IN
	for _, a := range answers {
		msg = append(msg, 0xc0, 12) // pointer to the question name
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], a.typ)
		binary.BigEndian.PutUint16(hdr[2:4], classIN)
		binary.BigEndian.PutUint32(hdr[4:8], a.ttl)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(a.rdata)))
		msg = append(msg, hdr[:]...)
		msg = append(msg, a.rdata...)
	}
	return msg
}

func encodeName(name string) []byte {
	var b []byte
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			b = append(b, byte(i-start))
			b = append(b, name[start:i]...)
			start = i + 1
		}
	}
	return append(b, 0)
}

func TestParseResponse(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::7").As16()
	cname := append([]byte{3, 'c', 'd', 'n'}, 0xc0, 12) // cdn.<question>
	msg := response("Evil.Example.COM", 0,
		rr{5, 300, cname},
		rr{typeA, 60, []byte{203, 0, 113, 9}},
		rr{typeAAAA, 120, v6[:]},
	)
	name, answers, err := ParseResponse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if name != "evil.example.com" {
		t.Fatalf("name = %q", name)
	}
	if len(answers) != 2 || answers[0].Addr.String() != "203.0.113.9" || answers[0].TTL != 60 ||
		answers[1].Addr.String() != "2001:db8::7" {
		t.Fatalf("answers = %+v", answers)
	}
}

func TestParseResponseRejects(t *testing.T) {
	ok := response("a.example", 0, rr{typeA, 60, []byte{1, 2, 3, 4}})
	query := append([]byte(nil), ok...)
	query[2] &^= 0x80
	loop := append(ok[:12:12], 0xc0, 12, 0, 1, 0, 1) // the question name points to itself
	for name, msg := range map[string][]byte{
		"query":     query,
		"nxdomain":  response("a.example", 3),
		"truncated": ok[:len(ok)-2],
		"short":     ok[:5],
		"loop":      loop,
	} {
		if _, _, err := ParseResponse(msg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestUDPPayload(t *testing.T) {
	payload := []byte("dns")
	udp := []byte{0, 53, 0x9c, 0x40, 0, 11, 0, 0}
	udp = append(udp, payload...)

	v4 := make([]byte, 24) // IHL 6: 4 bytes of options
	v4[0], v4[9] = 0x46, 17
	v4 = append(v4, udp...)
	if port, p, ok := UDPPayload(v4); !ok || port != 53 || string(p) != "dns" {
		t.Fatalf("IPv4: port=%d payload=%q ok=%v", port, p, ok)
	}
	frag := append([]byte(nil), v4...)
	frag[6] = 0x20 // more fragments
	if _, _, ok := UDPPayload(frag); ok {
		t.Fatal("IPv4 fragment accepted")
	}

	v6 := make([]byte, 40)
	v6[0], v6[6] = 0x60, 17
	v6 = append(v6, udp...)
	if port, p, ok := UDPPayload(v6); !ok || port != 53 || string(p) != "dns" {
		t.Fatalf("IPv6: port=%d payload=%q ok=%v", port, p, ok)
	}
	tcp := append([]byte(nil), v6...)
	tcp[6] = 6
	if _, _, ok := UDPPayload(tcp); ok {
		t.Fatal("TCP accepted")
	}
}

func TestCache(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(2)
	c.now = func() time.Time { return now }

	c.Add(netip.MustParseAddr("192.0.2.1"), "one.example", 30)
	if got := c.Lookup("::ffff:192.0.2.1"); got != "one.example" {
		t.Fatalf("lookup of the mapped address = %q", got)
	}
	// Short TTLs are kept for minTTL.
	now = now.Add(minTTL - time.Second)
	if got := c.Lookup("192.0.2.1"); got != "one.example" {
		t.Fatalf("lookup before minTTL = %q", got)
	}
	now = now.Add(2 * time.Second)
	if got := c.Lookup("192.0.2.1"); got != "" {
		t.Fatalf("lookup after expiry = %q", got)
	}

	// The oldest address is dropped when the cache is full.
	c.Add(netip.MustParseAddr("192.0.2.2"), "two.example", 3600)
	c.Add(netip.MustParseAddr("192.0.2.3"), "three.example", 3600)
	c.Add(netip.MustParseAddr("192.0.2.4"), "four.example", 3600)
	if c.Lookup("192.0.2.2") != "" || c.Lookup("192.0.2.3") != "three.example" || c.Lookup("192.0.2.4") != "four.example" {
		t.Fatal("eviction did not drop the oldest address")
	}
	// A new answer for the same address replaces the name.
	c.Add(netip.MustParseAddr("192.0.2.4"), "other.example", 3600)
	if got := c.Lookup("192.0.2.4"); got != "other.example" {
		t.Fatalf("after re-resolution = %q", got)
	}
	if c.Lookup("not an ip") != "" {
		t.Fatal("invalid input matched")
	}
}

func TestAddResponse(t *testing.T) {
	c := New(0)
	n := c.AddResponse(response("c2.example", 0, rr{typeA, 60, []byte{198, 51, 100, 7}}))
	if n != 1 || c.Lookup("198.51.100.7") != "c2.example" {
		t.Fatalf("added=%d lookup=%q", n, c.Lookup("198.51.100.7"))
	}
}
