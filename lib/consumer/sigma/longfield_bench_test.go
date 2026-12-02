package sigma

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	log "github.com/sirupsen/logrus"
)

// The cost of evaluating one exec event must not grow with rules x patterns x
// field bytes: exec events are evaluated on the ring-buffer reader goroutines,
// so a slow event drops kernel events. These benchmarks measure HandleEvent for
// exec events with short and multi-KB command lines, with the literal
// prefilter and without it (the evaluation before the prefilter).
//
// BenchmarkHandleEventLongFields/sigmahq-linux uses the SigmaHQ rules/linux
// folder (see sigmaHQLinuxRules) at the default --min-level medium;
// sigmahq-linux+emerging-threats adds rules-emerging-threats, as the packages
// install them. Both skip if the rules are absent. The synthetic variant
// always runs and has the same shape: keyword rules without a logsource
// category (evaluated on every event) and process_creation rules with
// |contains lists.

// execEvent is a process_creation event as the eBPF provider emits it.
type execEvent struct {
	fields enrichment.DataFieldsMap
}

func (e *execEvent) ID() provider.EventIdentifier {
	return provider.EventIdentifier{ProviderName: "LinuxEBPF", EventID: 1}
}
func (e *execEvent) Process() uint32 { return 4242 }
func (e *execEvent) Source() string  { return "LinuxEBPF:ProcessExec" }
func (e *execEvent) Time() time.Time { return time.Unix(1700000000, 0).UTC() }
func (e *execEvent) Value(fieldname string) enrichment.DataValue {
	return e.fields.Value(fieldname)
}
func (e *execEvent) ForEach(fn func(key string, value string)) { e.fields.ForEach(fn) }

func newExecEvent(cmdline, parentCmdline string) *execEvent {
	f := enrichment.DataFieldsMap{}
	f.AddField("Image", "/usr/lib/jvm/java-17-openjdk-amd64/bin/java")
	f.AddField("CommandLine", cmdline)
	f.AddField("ParentImage", "/usr/bin/bash")
	f.AddField("ParentCommandLine", parentCmdline)
	f.AddField("User", "builder")
	f.AddField("LogonId", "1000")
	f.AddField("CurrentDirectory", "/home/builder/src/Project")
	f.AddField("ProcessId", "4242")
	f.AddField("ParentProcessId", "4200")
	return &execEvent{fields: f}
}

// javaCmdline returns a benign Java command line of about n bytes: a long
// class path of mixed-case jar names, like build hosts run all day. Different
// variants give different strings.
func javaCmdline(n, variant int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Xms512m -Xmx4G -XX:+UseG1GC "+
		"-Dfile.encoding=UTF-8 -Djava.io.tmpdir=/var/tmp/Build%d -cp ", variant)
	for i := 0; b.Len() < n-60; i++ {
		fmt.Fprintf(&b, "/opt/Gradle/caches/Modules-%d/Library-Core-%d.%d.jar:", i+variant, i%7, i%13)
	}
	b.WriteString(" org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.5")
	return b.String()
}

type longFieldCase struct {
	name                   string
	cmdline, parentCmdline string
}

func longFieldCases() []longFieldCase {
	short := "/usr/bin/ls -l /var/tmp/some/directory"
	return []longFieldCase{
		{"cmdline=40B", short, "/bin/bash"},
		{"cmdline=4KB,parent=4KB", javaCmdline(4200, 1), javaCmdline(4200, 2)},
		{"cmdline=32KB,parent=32KB", javaCmdline(32*1024, 1), javaCmdline(32*1024, 2)},
		{"cmdline=40B,parent=32KB", short, javaCmdline(32*1024, 2)},
	}
}

func benchHandleEvent(b *testing.B, c *SigmaConsumer) {
	b.Helper()
	cases := longFieldCases()
	// Worst case for the literal prefilter: command lines that contain every
	// literal of every rule, so no rule is skipped.
	all := allRuleLiterals(c)
	cases = append(cases,
		longFieldCase{"cmdline=4KB,parent=4KB,all-literals", padTo(all, 4200, 1), padTo(all, 4200, 2)},
		longFieldCase{"cmdline=32KB,parent=32KB,all-literals", padTo(all, 32*1024, 1), padTo(all, 32*1024, 2)},
	)
	pf := c.prefilter
	for _, tc := range cases {
		ev := newExecEvent(tc.cmdline, tc.parentCmdline)
		// prefilter=off is the evaluation before the literal prefilter.
		for _, on := range []bool{true, false} {
			b.Run(fmt.Sprintf("%s/prefilter=%v", tc.name, map[bool]string{true: "on", false: "off"}[on]), func(b *testing.B) {
				c.prefilter = nil
				if on {
					c.prefilter = pf
				}
				defer func() { c.prefilter = pf }()
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					_ = c.HandleEvent(ev)
				}
			})
		}
	}
}

// allRuleLiterals joins every literal the active rules require.
func allRuleLiterals(c *SigmaConsumer) string {
	seen := map[string]bool{}
	var parts []string
	for _, tree := range c.ruleset.Rules {
		for _, clause := range tree.RequiredAtoms() {
			for _, a := range clause {
				if !seen[a.Token] {
					seen[a.Token] = true
					parts = append(parts, a.Token)
				}
			}
		}
	}
	return strings.Join(parts, " ")
}

// padTo puts s at the end of a Java command line of about n bytes (or returns
// s if it is longer).
func padTo(s string, n, variant int) string {
	if len(s) >= n {
		return s
	}
	return javaCmdline(n-len(s), variant) + " " + s
}

// newBenchConsumer loads the rules at dir. Alerts are throttled to one per rule
// so that the benchmarks measure rule evaluation, not alert output (which
// redacts every field of the event once per matching rule).
func newBenchConsumer(b *testing.B, dirs []string, minLevel string) *SigmaConsumer {
	b.Helper()
	lg := log.New()
	lg.SetOutput(io.Discard)
	c := New(Config{Logger: lg, MinLevel: minLevel, NoCollapseWS: true, ThrottleRate: 1e-9, ThrottleBurst: 1})
	if err := c.InitializeWithRules(dirs); err != nil {
		b.Fatal(err)
	}
	return c
}

func BenchmarkHandleEventLongFields(b *testing.B) {
	b.Run("sigmahq-linux", func(b *testing.B) {
		c := newBenchConsumer(b, sigmaHQLinuxRules(b)[:1], "medium")
		b.Logf("%d rules active", len(c.ruleset.Rules))
		benchHandleEvent(b, c)
	})
	b.Run("sigmahq-linux+emerging-threats", func(b *testing.B) {
		dirs := sigmaHQLinuxRules(b)
		if len(dirs) < 2 {
			b.Skip("no rules-emerging-threats next to the linux rules")
		}
		c := newBenchConsumer(b, dirs, "medium")
		b.Logf("%d rules active", len(c.ruleset.Rules))
		benchHandleEvent(b, c)
	})
	b.Run("synthetic", func(b *testing.B) {
		dir := b.TempDir()
		writeSyntheticRules(b, dir)
		benchHandleEvent(b, newBenchConsumer(b, []string{dir}, "medium"))
	})
}

// writeSyntheticRules writes rules shaped like the expensive SigmaHQ ones:
// keyword lists that apply to every event and |contains lists on the command
// line, none of which match the benchmark events.
func writeSyntheticRules(tb testing.TB, dir string) {
	tb.Helper()
	for r := 0; r < 10; r++ {
		var kw strings.Builder
		for k := 0; k < 30; k++ {
			fmt.Fprintf(&kw, "    - 'Suspicious-Keyword-%d-%d '\n    - '/dev/tcp/%d.%d'\n", r, k, r, k)
		}
		body := fmt.Sprintf("title: Keywords %d\nid: 00000000-0000-0000-0001-%012d\nlevel: high\n"+
			"logsource:\n  product: linux\ndetection:\n  keywords:\n%s  condition: keywords\n", r, r, kw.String())
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("kw%d.yml", r)), []byte(body), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	for r := 0; r < 40; r++ {
		var sel strings.Builder
		for k := 0; k < 8; k++ {
			fmt.Fprintf(&sel, "      - ' --Option-%d-%d'\n", r, k)
		}
		body := fmt.Sprintf("title: Contains %d\nid: 00000000-0000-0000-0002-%012d\nlevel: high\n"+
			"logsource:\n  product: linux\n  category: process_creation\ndetection:\n  selection:\n"+
			"    CommandLine|contains:\n%s  condition: selection\n", r, r, sel.String())
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("pc%d.yml", r)), []byte(body), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
}
