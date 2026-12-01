package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dryRunGoodRule = `title: Dry run test rule
id: 00000000-0000-0000-0000-0000000000d1
status: test
level: high
logsource:
  product: linux
  category: process_creation
detection:
  sel:
    Image|endswith: /bash
  condition: sel
`

// The condition names an identifier the rule does not define.
const dryRunBrokenRule = `title: Dry run broken rule
id: 00000000-0000-0000-0000-0000000000d2
status: test
level: high
logsource:
  product: linux
  category: process_creation
detection:
  sel:
    Image|endswith: /sh
  condition: sel and nothere
`

func writeDryRunFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// dryRunParams returns parameters for a dry run over rules and IOC files in
// temporary directories, with a log file that must never be created.
func dryRunParams(t *testing.T, rules map[string]string, filenameIOCs, c2IOCs string) (Parameters, string) {
	t.Helper()
	ruleDir := t.TempDir()
	for name, content := range rules {
		writeDryRunFile(t, ruleDir, name, content)
	}
	iocDir := t.TempDir()
	params := DefaultParameters()
	params.RuleDirs = []string{ruleDir}
	params.FilenameIOCPath = writeDryRunFile(t, iocDir, "filename-iocs.txt", filenameIOCs)
	params.C2IOCPath = writeDryRunFile(t, iocDir, "c2-iocs.txt", c2IOCs)
	params.LogFile = filepath.Join(t.TempDir(), "aurora.log")
	params.PprofListen = "127.0.0.1:0"
	params.StatsInterval = 0
	params.DryRun = true
	return params, params.LogFile
}

// A dry run loads rules and IOCs and returns without starting any provider,
// so it works without root and eBPF, as in CI. It opens no output.
func TestDryRunPassesAndOpensNoOutputs(t *testing.T) {
	params, logFile := dryRunParams(t, map[string]string{"good.yml": dryRunGoodRule},
		"/tmp/evil\\.sh;80\n", "198.51.100.7\nevil.example.com;90\n")
	a := New(params)
	if err := a.Run(); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}
	if a.listener != nil || a.auditProvider != nil || a.syslogProvider != nil || a.dnsSniffer != nil {
		t.Fatal("dry run started a provider")
	}
	if a.pprofSrv != nil {
		t.Fatal("dry run started the pprof endpoint")
	}
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Fatalf("dry run created the log file (stat error %v)", err)
	}
}

func TestDryRunFailsOnRuleThatCannotLoad(t *testing.T) {
	params, _ := dryRunParams(t, map[string]string{"good.yml": dryRunGoodRule, "broken.yml": dryRunBrokenRule},
		"/tmp/evil\\.sh;80\n", "198.51.100.7\n")
	err := New(params).Run()
	if err == nil || !strings.Contains(err.Error(), "1 Sigma rule(s) and 0 IOC line(s)") {
		t.Fatalf("Run() = %v, want a dry run failure naming 1 rule", err)
	}
}

func TestDryRunFailsOnInvalidIOCLines(t *testing.T) {
	params, _ := dryRunParams(t, map[string]string{"good.yml": dryRunGoodRule},
		"/tmp/evil\\.sh;80\n(unclosed;80\n/tmp/x;notanumber\n", "198.51.100.7\nbad:host\n")
	err := New(params).Run()
	if err == nil || !strings.Contains(err.Error(), "0 Sigma rule(s) and 3 IOC line(s)") {
		t.Fatalf("Run() = %v, want a dry run failure naming 3 IOC lines", err)
	}
}

// Rules that load but can never match on this host only fail a dry run with
// --strict-rules, as at a real start.
func TestDryRunWithStrictRulesFailsOnRuleThatCanNeverMatch(t *testing.T) {
	neverMatch := strings.NewReplacer(
		"Image|endswith: /bash", "Hashes|contains: MD5=",
		"0000000000d1", "0000000000d3",
		"Dry run test rule", "Dry run hashes rule",
	).Replace(dryRunGoodRule)
	params, _ := dryRunParams(t, map[string]string{"good.yml": dryRunGoodRule, "hashes.yml": neverMatch},
		"/tmp/evil\\.sh;80\n", "198.51.100.7\n")
	if err := New(params).Run(); err != nil {
		t.Fatalf("Run() without --strict-rules = %v, want nil", err)
	}
	params.StrictRules = true
	if err := New(params).Run(); err == nil || !strings.Contains(err.Error(), "--strict-rules") {
		t.Fatalf("Run() with --strict-rules = %v, want a --strict-rules failure", err)
	}
}
