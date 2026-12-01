// Package dnscache maps IP addresses to the host names that resolved to them,
// learned from DNS responses, so network events can carry a
// DestinationHostname.
package dnscache

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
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
	maxPointers  = 32 // compression pointers followed per name (loop guard)
)

var errShort = errors.New("dns: message too short")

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
		return "", nil, errors.New("dns: not a response")
	}
	if flags&0x000f != 0 {
		return "", nil, errors.New("dns: error response")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if qd != 1 {
		return "", nil, errors.New("dns: expected one question")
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

// readName decodes the domain name at off and returns it with the offset
// just after it in msg (after the first compression pointer, if any).
func readName(msg []byte, off int) (string, int, error) {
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
			if jumps++; jumps > maxPointers {
				return "", 0, errors.New("dns: compression loop")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errors.New("dns: bad label")
		default:
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

// skipName returns the offset just after the domain name at off.
func skipName(msg []byte, off int) (int, error) {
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
			return 0, errors.New("dns: bad label")
		default:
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
