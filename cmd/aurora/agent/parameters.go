package agent

import (
	"fmt"
	"strings"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
)

// Parameters holds all configuration options for the agent.
type Parameters struct {
	// Version is the Aurora Linux version displayed in startup output.
	Version string

	// RuleDirs contains directories with Sigma YAML rules.
	RuleDirs []string

	// FilenameIOCPath points to the filename IOC definitions file.
	// Empty uses the default path near the aurora binary.
	FilenameIOCPath string

	// C2IOCPath points to the C2 IOC definitions file.
	// Empty uses the default path near the aurora binary.
	C2IOCPath string

	// LogFile is the path to the output log file. Empty means stdout only.
	LogFile string

	// LogFileFormat controls log file output format (syslog or json).
	LogFileFormat string

	// JSONOutput enables JSON output format.
	JSONOutput bool

	// JSONFormat selects the layout of JSON output: "thor-v3" (default), the
	// THOR JSON log format version 3.0.0, or "aurora", the layout that Aurora
	// used before. An empty value means "thor-v3".
	JSONFormat string

	// LowPrio lowers process scheduling priority for reduced host impact.
	LowPrio bool

	// ProcessExclude excludes events whose process fields match this substring.
	ProcessExclude string

	// NoStdout disables match logging to standard output.
	NoStdout bool

	// TCPFormat controls TCP output format (syslog or json).
	TCPFormat string

	// TCPTarget sends match alerts via TCP to host:port.
	TCPTarget string

	// Trace enables very-verbose event tracing logs.
	Trace bool

	// UDPFormat controls UDP output format (syslog or json).
	UDPFormat string

	// UDPTarget sends match alerts via UDP to host:port.
	UDPTarget string

	// RingBufSizePages is the ring buffer size in pages (must be power of 2).
	RingBufSizePages int

	// CorrelationCacheSize is the LRU cache size for parent process correlation.
	CorrelationCacheSize int

	// CorrelationCacheMB is the memory budget of the parent process cache in
	// MiB. Least recently used entries are evicted beyond it, whatever
	// CorrelationCacheSize allows.
	CorrelationCacheMB int

	// ThrottleRate is the max Sigma matches per rule per second.
	ThrottleRate float64

	// ThrottleBurst is the burst size for the per-rule throttle.
	ThrottleBurst int

	// MinLevel is the minimum Sigma rule level loaded at initialization. The
	// default, medium, leaves out informational and low rules, which on a busy
	// host produce most of the matches.
	MinLevel string

	// Verbose enables debug-level logging.
	Verbose bool

	// StatsInterval is how often to log processing stats (seconds). 0 = disabled.
	StatsInterval int

	// SigmaNoCollapseWS disables sigma whitespace collapsing during pattern matching.
	// Enabled by default to avoid high regex allocation churn in long-running agents.
	// Set to false to preserve sigma whitespace normalization behavior.
	SigmaNoCollapseWS bool

	// PprofListen enables a local pprof HTTP endpoint on host:port.
	// Empty disables runtime profiling endpoints.
	PprofListen string

	// SyslogFiles lists syslog-style log files to tail (optional input for the
	// Sigma linux syslog/auth/sshd/cron/... rules). Empty = disabled.
	SyslogFiles []string

	// SyslogJournal also follows the systemd journal (needs journalctl).
	SyslogJournal bool

	// TamperProtection selects the anti-tamper mode: "detect" (default; alerts
	// on attempts to kill/debug Aurora or interfere with its eBPF programs,
	// hardens the process, verifies sensors with a canary), "enforce" (adds
	// BPF-LSM deny hooks; blocks other tracing eBPF tools) or "off".
	TamperProtection string

	// StrictRules makes startup fail if a Sigma rule cannot be loaded, or if
	// its logsource is collected but it can never match. Rules for a logsource
	// this host does not collect do not count.
	StrictRules bool

	// DryRun loads the Sigma rules and IOC files, reports what loaded, and
	// exits without loading eBPF programs, opening outputs or collecting
	// events. It fails if a rule or an IOC line cannot be loaded.
	DryRun bool

	// AuditMode selects where auditd-compatible records (the input of the
	// SigmaHQ linux/auditd rules) come from:
	//   "ebpf"   (default) synthesised natively from eBPF; no auditd needed
	//   "auditd" tail auditd log files instead (optional, needs auditd)
	//   "both"   eBPF records plus auditd log files
	//   "off"    do not produce auditd-compatible records
	// When empty the mode is "ebpf".
	AuditMode string

	// AuditLogFiles contains paths to auditd log files for the audit provider
	// (only used in auditd mode).
	AuditLogFiles []string
}

// Audit modes accepted by Parameters.AuditMode.
const (
	AuditModeEBPF   = "ebpf"
	AuditModeAuditd = "auditd"
	AuditModeBoth   = "both"
	AuditModeOff    = "off"

	// DefaultAuditLogPath is used in auditd mode when no --audit-log is given.
	DefaultAuditLogPath = "/var/log/audit/audit.log"
)

// ResolveAuditMode returns the effective, validated audit mode.
func (p Parameters) ResolveAuditMode() (string, error) {
	mode := strings.ToLower(strings.TrimSpace(p.AuditMode))
	switch mode {
	case "":
		if len(p.AuditLogFiles) > 0 {
			// Before --audit-mode existed, --audit-log alone meant "tail
			// these auditd logs": keep existing deployments working.
			return AuditModeAuditd, nil
		}
		return AuditModeEBPF, nil
	case AuditModeEBPF, AuditModeAuditd, AuditModeBoth, AuditModeOff:
		return mode, nil
	}
	return "", fmt.Errorf("--audit-mode must be one of: ebpf, auditd, both, off (got %q)", p.AuditMode)
}

// DefaultVersion is the version Aurora reports when the build does not set
// one (see -X main.version in the Makefile and release workflow).
const DefaultVersion = "0.2.0"

// DefaultParameters returns parameters with sensible defaults.
func DefaultParameters() Parameters {
	return Parameters{
		Version:              DefaultVersion,
		RingBufSizePages:     2048, // 8 MB
		CorrelationCacheSize: 16384,
		CorrelationCacheMB:   int(enrichment.DefaultCorrelationCacheBytes >> 20),
		ThrottleRate:         1.0,
		ThrottleBurst:        5,
		MinLevel:             "medium",
		StatsInterval:        60,
		SigmaNoCollapseWS:    true,
		JSONFormat:           jsonFormatThorV3,
	}
}
