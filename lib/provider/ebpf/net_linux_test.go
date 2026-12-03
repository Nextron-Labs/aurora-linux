//go:build linux

package ebpf

import (
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
)

// TestNetAcceptProgramsMatchLoader checks the programs net_accept.go attaches
// and the order it prefers them in.
func TestNetAcceptProgramsMatchLoader(t *testing.T) {
	spec, err := loadNetAccept()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"net_events", "net_lost_events", "self_pids"} {
		if spec.Maps[m] == nil {
			t.Errorf("map %s missing", m)
		}
	}
	if p := spec.Programs[netGraftProgram]; p == nil || p.AttachTo != "security_sock_graft" || p.AttachType != ciliumebpf.AttachTraceFEntry {
		t.Errorf("%s is not fentry/security_sock_graft: %+v", netGraftProgram, p)
	}
	if p := spec.Programs[netAcceptProgram]; p == nil || p.AttachTo != "inet_accept" || p.AttachType != ciliumebpf.AttachTraceFExit {
		t.Errorf("%s is not fexit/inet_accept: %+v", netAcceptProgram, p)
	}
	if len(spec.Programs) != 2 {
		t.Errorf("%d programs, the loader knows 2", len(spec.Programs))
	}

	for _, c := range []struct {
		missing  []string
		want     string
		wantHook string
	}{
		{nil, netGraftProgram, "security_sock_graft"},
		{[]string{netGraftProgram}, netAcceptProgram, "inet_accept"},
		{[]string{netGraftProgram, netAcceptProgram}, "", ""},
	} {
		s := spec.Copy()
		for _, m := range c.missing {
			delete(s.Programs, m) // as pruneMissingAttachTargets does
		}
		name, hook := selectNetAcceptProgram(s)
		if name != c.want || hook != c.wantHook {
			t.Errorf("without %v: selected %q (%q), want %q (%q)", c.missing, name, hook, c.want, c.wantHook)
		}
		if want := map[bool]int{true: 1, false: 0}[c.want != ""]; len(s.Programs) != want {
			t.Errorf("without %v: %d programs left to load, want %d", c.missing, len(s.Programs), want)
		}
	}
}
