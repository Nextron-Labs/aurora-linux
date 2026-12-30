package ebpf

import (
	"encoding/binary"
	"strconv"
	"testing"
)

// netRecord lays out a struct net_event (bpf/aurora_net.h) at its C offsets,
// which _Static_asserts in aurora_net.h pin to these values.
func netRecord(pid, uid uint32, lport, rport uint16, laddr, raddr [16]byte, family, initiated, flags uint8) []byte {
	b := make([]byte, 80)
	binary.LittleEndian.PutUint64(b[0:], 1234567)
	setIdentity(b, pid, uid, 0, 0, 0)
	binary.LittleEndian.PutUint16(b[36:], lport)
	binary.LittleEndian.PutUint16(b[38:], rport)
	copy(b[40:56], laddr[:])
	copy(b[56:72], raddr[:])
	b[72] = family
	b[73] = initiated
	b[74] = flags
	return b
}

// setIdentity fills the process fields that file, network and BPF events
// share.
func setIdentity(b []byte, pid, uid, ppid uint32, startNs, execID uint64) {
	binary.LittleEndian.PutUint64(b[8:], startNs)
	binary.LittleEndian.PutUint64(b[16:], execID)
	binary.LittleEndian.PutUint32(b[24:], pid)
	binary.LittleEndian.PutUint32(b[28:], uid)
	binary.LittleEndian.PutUint32(b[32:], ppid)
}

func v4mapped(a, b, c, d byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d}
}

func TestDecodeNetEventLayout(t *testing.T) {
	if netEventSize != 80 {
		t.Fatalf("netEventSize = %d, want 80 (sizeof struct net_event)", netEventSize)
	}
	laddr, raddr := v4mapped(192, 168, 1, 1), v4mapped(203, 0, 113, 5)
	var e bpfNetEvent
	rec := netRecord(4242, 33, 22, 54321, laddr, raddr, 2, 0, netFlagNoProcess)
	setIdentity(rec, 4242, 33, 4241, 777, 5)
	if err := decodeNetEvent(rec, &e); err != nil {
		t.Fatal(err)
	}
	want := bpfNetEvent{
		TimestampNs: 1234567, StartNs: 777, ExecID: 5, Pid: 4242, Uid: 33, Ppid: 4241, LocalPort: 22, RemotePort: 54321,
		LocalAddr: laddr, RemoteAddr: raddr, Family: 2, Initiated: 0, Flags: netFlagNoProcess,
	}
	if e != want {
		t.Errorf("decodeNetEvent() = %+v, want %+v", e, want)
	}
	if err := decodeNetEvent(make([]byte, 79), &e); err == nil {
		t.Error("short net record accepted")
	}
}

func newNetTestListener(t *testing.T) (*Listener, *[]string) {
	t.Helper()
	uc, err := NewUserCache(16)
	if err != nil {
		t.Fatal(err)
	}
	var looked []string
	l := &Listener{userCache: uc}
	l.SetHostnameLookup(func(ip string) string {
		looked = append(looked, ip)
		return ""
	})
	return l, &looked
}

// Inbound connection seen by the tracepoint in softirq context: no process,
// the remote client is the source and the local listener the destination.
func TestParseNetEventInboundWithoutProcess(t *testing.T) {
	l, looked := newNetTestListener(t)
	// pid/uid as a buggy kernel side might leave them: must be ignored.
	rec := netRecord(1, 0, 22, 54321, v4mapped(192, 168, 1, 1), v4mapped(203, 0, 113, 5), 2, 0, netFlagNoProcess)
	evt, err := l.parseNetEvent(rec)
	if err != nil {
		t.Fatal(err)
	}
	if evt.Process() != 0 {
		t.Errorf("Process() = %d, want 0", evt.Process())
	}
	for _, key := range []string{"Image", "User", "ProcessId"} {
		if v := evt.Value(key); v.Valid {
			t.Errorf("%s = %q, want absent", key, v.String)
		}
	}
	checks := map[string]string{
		"Initiated":       "false",
		"SourceIp":        "203.0.113.5",
		"SourcePort":      "54321",
		"DestinationIp":   "192.168.1.1",
		"DestinationPort": "22",
	}
	for key, want := range checks {
		if v := evt.Value(key); v.String != want {
			t.Errorf("%s = %q, want %q", key, v.String, want)
		}
	}
	if len(*looked) != 1 || (*looked)[0] != "192.168.1.1" {
		t.Errorf("hostname looked up for %v, want [192.168.1.1] (DestinationIp)", *looked)
	}
}

// Inbound connection reported by the accept() hook: attributed to the
// accepting process.
func TestParseNetEventInboundFromAccept(t *testing.T) {
	l, _ := newNetTestListener(t)
	pid := uint32(4242)
	rec := netRecord(pid, 0, 8080, 40000, v4mapped(10, 0, 0, 1), v4mapped(203, 0, 113, 5), 10, 0, 0)
	evt, err := l.parseNetEvent(rec)
	if err != nil {
		t.Fatal(err)
	}
	if evt.Process() != pid {
		t.Errorf("Process() = %d, want %d", evt.Process(), pid)
	}
	checks := map[string]string{
		"ProcessId":       strconv.Itoa(int(pid)),
		"User":            l.userCache.Lookup(0),
		"Initiated":       "false",
		"SourceIp":        "203.0.113.5",
		"SourcePort":      "40000",
		"DestinationIp":   "10.0.0.1",
		"DestinationPort": "8080",
	}
	for key, want := range checks {
		if v := evt.Value(key); !v.Valid || v.String != want {
			t.Errorf("%s = %+v, want %q", key, v, want)
		}
	}
	if v := evt.Value("Image"); !v.Valid {
		t.Error("Image absent on an attributed event")
	}
}

func TestParseNetEventOutbound(t *testing.T) {
	l, looked := newNetTestListener(t)
	rec := netRecord(4242, 0, 0, 443, v4mapped(192, 168, 1, 100), v4mapped(203, 0, 113, 5), 2, 1, 0)
	evt, err := l.parseNetEvent(rec)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{
		"ProcessId":       "4242",
		"Initiated":       "true",
		"SourceIp":        "192.168.1.100",
		"SourcePort":      "0", // ephemeral port not chosen yet at SYN_SENT
		"DestinationIp":   "203.0.113.5",
		"DestinationPort": "443",
	}
	for key, want := range checks {
		if v := evt.Value(key); !v.Valid || v.String != want {
			t.Errorf("%s = %+v, want %q", key, v, want)
		}
	}
	if len(*looked) != 1 || (*looked)[0] != "203.0.113.5" {
		t.Errorf("hostname looked up for %v, want [203.0.113.5]", *looked)
	}
}
