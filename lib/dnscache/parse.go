// Package dnscache maps IP addresses to the host names that resolved to them,
// learned from DNS responses, so network events can carry a
// DestinationHostname.
package dnscache

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Answer is one address record of a DNS response.
type Answer struct {
	Addr netip.Addr
	TTL  uint32
}

const (
	dnsHeaderLen = 12
	typeA        = 1
	typeAAAA     = 28
	classIN      = 1
	// maxNameLen is the longest name on the wire, length octets and the
	// root label included (RFC 1035 section 3.1): 253 characters as text.
	// Labels are at most 63 bytes by their encoding.
	maxNameLen = 255
	// maxPointers bounds the compression pointers followed per name. A
	// compressor points only at labels it wrote, so at least one label lies
	// between two pointers of a name, and a name of maxNameLen bytes has at
	// most 127 labels.
	maxPointers = (maxNameLen + 1) / 2
)

// The parser runs on every packet from port 53, so rejecting one must not
// allocate.
var (
	errShort           = errors.New("dns: message too short")
	errNotResponse     = errors.New("dns: not a response")
	errRcode           = errors.New("dns: error response")
	errQuestions       = errors.New("dns: expected one question")
	errBadLabel        = errors.New("dns: bad label type")
	errNameTooLong     = errors.New("dns: name longer than 255 bytes")
	errBadPointer      = errors.New("dns: compression pointer does not point backwards")
	errTooManyPointers = errors.New("dns: too many compression pointers")
)

// ParseResponse returns the question name of a successful DNS response and its
// A and AAAA answers. Every address is attributed to the question name, which
// is what the client asked for, also when the answers follow a CNAME chain.
// The name is lower-case without the trailing dot.
func ParseResponse(msg []byte) (string, []Answer, error) {
	if len(msg) < dnsHeaderLen {
		return "", nil, errShort
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return "", nil, errNotResponse
	}
	if flags&0x000f != 0 {
		return "", nil, errRcode
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if qd != 1 {
		return "", nil, errQuestions
	}

	name, off, err := readName(msg, dnsHeaderLen)
	if err != nil {
		return "", nil, err
	}
	off += 4 // QTYPE, QCLASS
	if off > len(msg) {
		return "", nil, errShort
	}

	var answers []Answer
	for i := 0; i < an; i++ {
		if off, err = skipName(msg, off); err != nil {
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

// readName decodes the domain name at off and returns it, lower-case and
// without the trailing dot, with the offset just after it in msg (after the
// first compression pointer, if any).
//
// The work is bounded by the protocol limits, whatever the message: the name
// may be at most maxNameLen bytes long on the wire, and a compression pointer
// is followed only to an offset after the header and before the start of the
// segment it ends, so pointers cannot loop, and at most maxPointers of them.
// The labels are copied into a fixed buffer; only the result is allocated.
func readName(msg []byte, off int) (string, int, error) {
	var buf [maxNameLen]byte // the text form, at most maxNameLen-2 bytes
	n := 0                   // bytes used in buf
	wire := 1                // wire length so far, the root label included
	end := -1
	start := off // where the current segment of labels starts
	for pointers := 0; ; {
		if off >= len(msg) {
			return "", 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return lowerName(buf[:n]), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if ptr < dnsHeaderLen || ptr >= start {
				return "", 0, errBadPointer
			}
			if pointers++; pointers > maxPointers {
				return "", 0, errTooManyPointers
			}
			if end < 0 {
				end = off + 2
			}
			off, start = ptr, ptr
		case l&0xc0 != 0:
			return "", 0, errBadLabel
		default:
			if wire += 1 + l; wire > maxNameLen {
				return "", 0, errNameTooLong
			}
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			if n > 0 {
				buf[n] = '.'
				n++
			}
			n += copy(buf[n:], msg[off+1:off+1+l])
			off += 1 + l
		}
	}
}

// lowerName returns name as a string with ASCII letters lowered in place.
// DNS compares names case-insensitively in ASCII only; a name with other
// bytes is not a host name and is lowered as Unicode, which also replaces
// invalid UTF-8.
func lowerName(name []byte) string {
	for i, c := range name {
		switch {
		case c >= utf8.RuneSelf:
			return strings.ToLower(string(name))
		case 'A' <= c && c <= 'Z':
			name[i] = c + 'a' - 'A'
		}
	}
	return string(name)
}

// skipName returns the offset just after the domain name at off. It does not
// follow compression pointers, so its work is linear in the bytes it skips;
// the part of the name before a pointer must still fit in maxNameLen bytes.
func skipName(msg []byte, off int) (int, error) {
	wire := 1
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
			if wire += 1 + l; wire > maxNameLen {
				return 0, errNameTooLong
			}
			off += 1 + l
		}
	}
}

// UDPPayload returns the source port and payload of an IPv4 or IPv6 UDP
// packet that starts at its network header. IPv6 extension headers and IPv4
// fragments are not supported.
func UDPPayload(pkt []byte) (srcPort uint16, payload []byte, ok bool) {
	if len(pkt) < 1 {
		return 0, nil, false
	}
	var udp []byte
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 17 {
			return 0, nil, false
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 { // MF flag or fragment offset
			return 0, nil, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return 0, nil, false
		}
		udp = pkt[ihl:]
	case 6:
		if len(pkt) < 40 || pkt[6] != 17 {
			return 0, nil, false
		}
		udp = pkt[40:]
	default:
		return 0, nil, false
	}
	if len(udp) < 8 {
		return 0, nil, false
	}
	ulen := int(binary.BigEndian.Uint16(udp[4:6]))
	if ulen < 8 || ulen > len(udp) {
		ulen = len(udp)
	}
	return binary.BigEndian.Uint16(udp[0:2]), udp[8:ulen], true
}
