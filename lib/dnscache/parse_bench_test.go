package dnscache

import (
	"encoding/binary"
	"testing"
)

// craftedLoop returns the response the review measured: a 1.4 KB question
// name of two-byte labels that ends in a compression pointer back to its own
// start (offset 12). The old decoder walked it 33 times before it gave up.
func craftedLoop() []byte {
	msg := header(1, 1)
	for len(msg) < 1410 {
		msg = append(msg, 2, 'a', 'a')
	}
	return append(msg, 0xc0, dnsHeaderLen, 0, 1, 0, 1)
}

// craftedLongName returns a response whose question name is 1.4 KB long,
// far over the 255-byte limit, with one A answer.
func craftedLongName() []byte {
	msg := header(1, 1)
	for len(msg) < 1410 {
		msg = append(msg, 2, 'a', 'a')
	}
	msg = append(msg, 0, 0, 1, 0, 1)
	return append(msg, 0xc0, dnsHeaderLen, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
}

// header returns a response header with the given section counts.
func header(qd, an uint16) []byte {
	msg := make([]byte, dnsHeaderLen, 1500)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180)
	binary.BigEndian.PutUint16(msg[4:6], qd)
	binary.BigEndian.PutUint16(msg[6:8], an)
	return msg
}

func BenchmarkParseResponse(b *testing.B) {
	cname := append([]byte{3, 'c', 'd', 'n'}, 0xc0, 12)
	for _, bc := range []struct {
		name string
		msg  []byte
	}{
		{"normal", response("www.Example.com", 0, rr{typeA, 60, []byte{192, 0, 2, 1}})},
		{"cname", response("www.Example.com", 0, rr{5, 300, cname}, rr{typeA, 60, []byte{192, 0, 2, 1}})},
		{"crafted-loop", craftedLoop()},
		{"crafted-long-name", craftedLongName()},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(bc.msg)))
			for b.Loop() {
				_, _, _ = ParseResponse(bc.msg)
			}
		})
	}
}
