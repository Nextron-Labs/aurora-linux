package agent

import "testing"

// fieldCatalog decides which Sigma fields the enabled event sources can emit,
// so the consumer can exclude rules that can never match.
func TestFieldCatalog(t *testing.T) {
	cases := []struct {
		name      string
		auditMode string
		syslog    bool
		service   string
		field     string
		want      bool
	}{
		// Rules without a service: eBPF process, file, network and bpf events.
		{"process field", AuditModeEBPF, false, "", "CommandLine", true},
		{"file field", AuditModeEBPF, false, "", "TargetFilename", true},
		{"network field", AuditModeEBPF, false, "", "DestinationIp", true},
		{"windows-only field", AuditModeEBPF, false, "", "OriginalFileName", false},
		{"hash field", AuditModeEBPF, false, "", "Hashes", false},
		{"audit field is not a process field", AuditModeEBPF, false, "", "exe", false},

		// auditd rules depend on the audit mode.
		{"ebpf audit field", AuditModeEBPF, false, "auditd", "exe", true},
		{"ebpf audit argument", AuditModeEBPF, false, "auditd", "a12", true},
		{"ebpf unknown audit field", AuditModeEBPF, false, "auditd", "OriginalFileName", false},
		{"raw audit log: any field", AuditModeAuditd, false, "auditd", "anything_goes", true},
		{"both: any field", AuditModeBoth, false, "auditd", "anything_goes", true},
		{"audit off", AuditModeOff, false, "auditd", "exe", false},

		// Syslog services: only the fields the syslog provider emits.
		{"syslog message", AuditModeEBPF, true, "sshd", "message", true},
		{"syslog program", AuditModeEBPF, true, "syslog", "program", true},
		{"syslog parsed key", AuditModeEBPF, true, "sudo", "USER", false},
		{"syslog off", AuditModeEBPF, false, "sshd", "message", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := fieldCatalog(c.auditMode, c.syslog)(c.service, c.field)
			if got != c.want {
				t.Fatalf("fieldCatalog(%q, %v)(%q, %q) = %v, want %v", c.auditMode, c.syslog, c.service, c.field, got, c.want)
			}
		})
	}
}
