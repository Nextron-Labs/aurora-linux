package ebpf

import (
	"runtime"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

func TestJoinCmdline(t *testing.T) {
	tests := []struct {
		name        string
		input       []byte
		wantCmdline string
		wantTrunc   bool
	}{
		{
			name:        "normal command",
			input:       []byte("python3\x00-c\x00import os\x00"),
			wantCmdline: "python3 -c import os",
			wantTrunc:   false,
		},
		{
			name:        "single arg",
			input:       []byte("ls\x00"),
			wantCmdline: "ls",
			wantTrunc:   false,
		},
		{
			name:        "empty",
			input:       []byte{},
			wantCmdline: "",
			wantTrunc:   false,
		},
		{
			name:        "multi args with spaces",
			input:       []byte("base64\x00-d\x00/tmp/encoded_payload.b64\x00"),
			wantCmdline: "base64 -d /tmp/encoded_payload.b64",
			wantTrunc:   false,
		},
		{
			name:        "no trailing NUL",
			input:       []byte("echo\x00hello"),
			wantCmdline: "echo hello",
			wantTrunc:   false,
		},
		{
			name:        "trailing spaces and empty args",
			input:       []byte("sleep\x00 \x00\x00  \x00"),
			wantCmdline: "sleep",
			wantTrunc:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, trunc := joinCmdline(tt.input)
			if got != tt.wantCmdline {
				t.Errorf("joinCmdline() cmdline = %q, want %q", got, tt.wantCmdline)
			}
			if trunc != tt.wantTrunc {
				t.Errorf("joinCmdline() truncated = %v, want %v", trunc, tt.wantTrunc)
			}
		})
	}
}

func TestJoinCmdlineTruncated(t *testing.T) {
	// Create a buffer exactly at maxCmdlineBytes
	data := make([]byte, maxCmdlineBytes)
	for i := range data {
		data[i] = 'A'
	}

	got, trunc := joinCmdline(data)
	if !trunc {
		t.Error("expected truncated=true for full buffer")
	}
	if !strings.HasSuffix(got, " ...(truncated)") {
		t.Errorf("expected truncation suffix, got: %q", got[len(got)-30:])
	}
}

func TestNullTermStr(t *testing.T) {
	tests := []struct {
		name   string
		input  []byte
		maxLen int
		want   string
	}{
		{
			name:   "normal",
			input:  []byte{'h', 'e', 'l', 'l', 'o', 0, 'x', 'x'},
			maxLen: 8,
			want:   "hello",
		},
		{
			name:   "no null",
			input:  []byte{'h', 'e', 'l', 'l', 'o'},
			maxLen: 5,
			want:   "hello",
		},
		{
			name:   "empty",
			input:  []byte{0, 'x', 'x'},
			maxLen: 3,
			want:   "",
		},
		{
			name:   "maxLen zero",
			input:  []byte{'h', 'e', 'l', 'l', 'o'},
			maxLen: 0,
			want:   "hello",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nullTermStr(tt.input, tt.maxLen)
			if got != tt.want {
				t.Errorf("nullTermStr() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBuildExecFieldsMap(t *testing.T) {
	fields := buildExecFieldsMap(
		1234, // pid
		1000, // ppid
		0,    // uid
		"/usr/bin/bash",
		"/usr/bin/bash",
		"bash -c ./exploit.sh",
		false,
		"/tmp",
		"0",
		"root",
		"/bin/systemd",
		"systemd",
	)

	checks := map[string]string{
		"Image":             "/usr/bin/bash",
		"CommandLine":       "bash -c ./exploit.sh",
		"ParentImage":       "/bin/systemd",
		"ParentCommandLine": "systemd",
		"User":              "root",
		"LogonId":           "0",
		"CurrentDirectory":  "/tmp",
		"ProcessId":         "1234",
		"ParentProcessId":   "1000",
	}

	for key, expected := range checks {
		v := fields.Value(key)
		if !v.Valid {
			t.Errorf("field %q not found", key)
			continue
		}
		if v.String != expected {
			t.Errorf("field %q = %q, want %q", key, v.String, expected)
		}
	}

	// CommandLineTruncated should not be set
	v := fields.Value("CommandLineTruncated")
	if v.Valid {
		t.Error("CommandLineTruncated should not be set when not truncated")
	}
}

func TestBuildExecFieldsMapTruncated(t *testing.T) {
	fields := buildExecFieldsMap(
		1234, 1000, 0,
		"/usr/bin/bash", "/usr/bin/bash",
		"long command ...(truncated)",
		true, // truncated
		"/tmp", "0", "root",
		"/bin/systemd", "systemd",
	)

	v := fields.Value("CommandLineTruncated")
	if !v.Valid || v.String != "true" {
		t.Errorf("CommandLineTruncated = %v, want valid=true, string=true", v)
	}
}

func TestBuildFileFieldsMap(t *testing.T) {
	fields := buildFileFieldsMap(
		9100, 0,
		"/etc/cron.d/updater",
		"/bin/bash",
		"root",
		0x241,
	)

	checks := map[string]string{
		"TargetFilename": "/etc/cron.d/updater",
		"Image":          "/bin/bash",
		"User":           "root",
		"ProcessId":      "9100",
	}

	for key, expected := range checks {
		v := fields.Value(key)
		if !v.Valid {
			t.Errorf("field %q not found", key)
			continue
		}
		if v.String != expected {
			t.Errorf("field %q = %q, want %q", key, v.String, expected)
		}
	}
}

func TestBuildNetFieldsMap(t *testing.T) {
	fields := buildNetFieldsMap(
		&netProcess{pid: 7500, image: "/bin/bash", user: "www-data"},
		netConn{
			srcIP: "192.168.1.100", srcPort: 45678,
			dstIP: "10.0.0.1", dstPort: 4242,
			dstHostname: "c2.example.com",
			initiated:   true,
		},
	)

	checks := map[string]string{
		"Image":           "/bin/bash",
		"DestinationIp":   "10.0.0.1",
		"DestinationPort": "4242",
		"SourceIp":        "192.168.1.100",
		"SourcePort":      "45678",
		"Initiated":       "true",
		"User":            "www-data",
		"ProcessId":       "7500",
		"Protocol":        "tcp",

		"DestinationHostname": "c2.example.com",
	}

	for key, expected := range checks {
		v := fields.Value(key)
		if !v.Valid {
			t.Errorf("field %q not found", key)
			continue
		}
		if v.String != expected {
			t.Errorf("field %q = %q, want %q", key, v.String, expected)
		}
	}
}

func TestBuildNetFieldsMapInbound(t *testing.T) {
	fields := buildNetFieldsMap(
		&netProcess{pid: 100, image: "/usr/sbin/sshd", user: "root"},
		netConn{srcIP: "10.0.0.5", srcPort: 54321, dstIP: "192.168.1.1", dstPort: 22},
	)

	checks := map[string]string{
		"Initiated":       "false",
		"Image":           "/usr/sbin/sshd",
		"ProcessId":       "100",
		"SourceIp":        "10.0.0.5",
		"SourcePort":      "54321",
		"DestinationIp":   "192.168.1.1",
		"DestinationPort": "22",
	}
	for key, expected := range checks {
		if v := fields.Value(key); !v.Valid || v.String != expected {
			t.Errorf("field %q = %+v, want %q", key, v, expected)
		}
	}
}

// An inbound connection seen only in softirq context has no process: the
// process fields must be absent, not filled with whatever task was running.
func TestBuildNetFieldsMapWithoutProcess(t *testing.T) {
	fields := buildNetFieldsMap(nil, netConn{srcIP: "10.0.0.5", srcPort: 54321, dstIP: "192.168.1.1", dstPort: 22})
	for _, key := range []string{"Image", "User", "ProcessId"} {
		if v := fields.Value(key); v.Valid {
			t.Errorf("field %q = %q, want absent", key, v.String)
		}
	}
	if v := fields.Value("DestinationPort"); v.String != "22" {
		t.Errorf("DestinationPort = %q, want 22", v.String)
	}
}

func TestNetConnFromRaw(t *testing.T) {
	v4 := func(a, b, c, d byte) [16]byte {
		return [16]byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d}
	}
	v6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 0x01}
	v6peer := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 0x02}
	tests := []struct {
		name string
		raw  bpfNetEvent
		want netConn
	}{
		{
			name: "outbound: local end is the source",
			raw: bpfNetEvent{Family: 2, Initiated: 1, LocalAddr: v4(192, 168, 1, 100), LocalPort: 45678,
				RemoteAddr: v4(203, 0, 113, 5), RemotePort: 443},
			want: netConn{srcIP: "192.168.1.100", srcPort: 45678, dstIP: "203.0.113.5", dstPort: 443, initiated: true},
		},
		{
			name: "inbound: remote client is the source, local listener the destination",
			raw: bpfNetEvent{Family: 2, Initiated: 0, LocalAddr: v4(192, 168, 1, 1), LocalPort: 22,
				RemoteAddr: v4(203, 0, 113, 5), RemotePort: 54321},
			want: netConn{srcIP: "203.0.113.5", srcPort: 54321, dstIP: "192.168.1.1", dstPort: 22},
		},
		{
			name: "inbound IPv6",
			raw:  bpfNetEvent{Family: 10, LocalAddr: v6, LocalPort: 8080, RemoteAddr: v6peer, RemotePort: 40000},
			want: netConn{srcIP: "2001:db8::2", srcPort: 40000, dstIP: "2001:db8::1", dstPort: 8080},
		},
		{
			name: "inbound IPv4 client on a dual-stack socket",
			raw: bpfNetEvent{Family: 10, LocalAddr: v4(10, 0, 0, 1), LocalPort: 8080,
				RemoteAddr: v4(203, 0, 113, 5), RemotePort: 40000},
			want: netConn{srcIP: "203.0.113.5", srcPort: 40000, dstIP: "10.0.0.1", dstPort: 8080},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := netConnFromRaw(&tt.raw); got != tt.want {
				t.Errorf("netConnFromRaw() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestFormatIPv4(t *testing.T) {
	// IPv4-mapped-v6: ::ffff:10.0.0.1
	var addr [16]byte
	addr[10] = 0xff
	addr[11] = 0xff
	addr[12] = 10
	addr[13] = 0
	addr[14] = 0
	addr[15] = 1

	got := formatIPv4(addr)
	if got != "10.0.0.1" {
		t.Errorf("formatIPv4() = %q, want %q", got, "10.0.0.1")
	}
}

func TestFormatIPv4Loopback(t *testing.T) {
	var addr [16]byte
	addr[10] = 0xff
	addr[11] = 0xff
	addr[12] = 127
	addr[13] = 0
	addr[14] = 0
	addr[15] = 1

	got := formatIPv4(addr)
	if got != "127.0.0.1" {
		t.Errorf("formatIPv4() = %q, want %q", got, "127.0.0.1")
	}
}

func TestFormatIPv6AllZero(t *testing.T) {
	var addr [16]byte

	got := formatIPv6(addr)
	if got != "::" {
		t.Errorf("formatIPv6() = %q, want %q", got, "::")
	}
}

func TestFormatIPv6V4Mapped(t *testing.T) {
	addr := [16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: 0, 15: 1}
	if got := formatIPv6(addr); got != "10.0.0.1" {
		t.Errorf("formatIPv6() = %q, want %q", got, "10.0.0.1")
	}
}

func TestFormatIPv6Compressed(t *testing.T) {
	addr := [16]byte{
		0x20, 0x01, // 2001
		0x0d, 0xb8, // db8
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x01, // 1
	}

	got := formatIPv6(addr)
	if got != "2001:db8::1" {
		t.Errorf("formatIPv6() = %q, want %q", got, "2001:db8::1")
	}
}

// An argv padded with trailing spaces or empty arguments turns into a short
// command line. It must not keep the whole /proc buffer alive behind it: the
// parent process cache charges an entry by the length of its strings, so a
// pinned 32 KiB buffer per process let an unprivileged user fill the heap far
// beyond the cache's byte budget.
func TestJoinCmdlinePaddedArgvKeepsNoBuffer(t *testing.T) {
	const entries = 2048
	const budget = 4 << 20 // 2048 pinned buffers would hold 64 MiB
	data := []byte("sleep\x00" + strings.Repeat(" \x00", 16000))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	c, err := enrichment.NewCorrelatorWithBudget(entries, budget)
	if err != nil {
		t.Fatal(err)
	}
	for pid := uint32(1); pid <= entries; pid++ {
		cmdline, truncated := joinCmdline(data)
		if cmdline != "sleep" || truncated {
			t.Fatalf("joinCmdline() = %q, %v; want \"sleep\", false", cmdline, truncated)
		}
		c.Store(pid, &enrichment.ProcessInfo{PID: pid, Image: "/usr/bin/sleep", CommandLine: cmdline})
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	live := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if c.Len() != entries {
		t.Fatalf("Len() = %d, want %d: short command lines should all fit", c.Len(), entries)
	}
	if live > budget {
		t.Fatalf("live heap grew by %d KiB for %d entries charged %d KiB", live>>10, entries, c.Bytes()>>10)
	}
	runtime.KeepAlive(c)
}
