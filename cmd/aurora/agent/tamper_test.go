package agent

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	ebpfprovider "github.com/Nextron-Labs/aurora-linux/lib/provider/ebpf"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	"github.com/NextronSystems/jsonlog/thorlog/parser"
	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
	log "github.com/sirupsen/logrus"
)

var canarySources = []string{ebpfprovider.SourceProcessExec, ebpfprovider.SourceFileCreate,
	ebpfprovider.SourceNetConnect, ebpfprovider.SourceAudit}

func kinds(alerts []ebpfprovider.TamperAlert) map[string]int {
	m := map[string]int{}
	for _, a := range alerts {
		m[a.Kind]++
	}
	return m
}

// /tmp read-only (or missing, or out of inodes): the probe file can't be
// created round after round. That must never restart Aurora nor raise a
// critical alert; it raises one rate-limited medium alert naming the cause.
func TestCanaryInconclusiveNeverRestarts(t *testing.T) {
	tr := newCanaryTracker()
	cause := "the canary could not create its probe file: /run/aurora-linux: read-only file system"
	res := ebpfprovider.CanaryResult{Inconclusive: map[string]string{ebpfprovider.SourceFileCreate: cause}}
	now := time.Now()
	var warned []ebpfprovider.TamperAlert
	for i := 0; i < 20; i++ {
		alerts, restart := tr.round(canarySources, res, nil, false, now)
		if restart {
			t.Fatalf("round %d: inconclusive rounds restarted Aurora", i)
		}
		for _, a := range alerts {
			if a.Kind != "canary-inconclusive" || a.Severity != ebpfprovider.SeverityMedium {
				t.Fatalf("round %d: unexpected alert %+v", i, a)
			}
			warned = append(warned, a)
		}
		now = now.Add(canaryInterval)
	}
	if len(warned) != 1 {
		t.Fatalf("got %d canary-inconclusive alerts in 10 minutes, want 1 (rate limit)", len(warned))
	}
	a := warned[0]
	if !strings.Contains(a.Message, "read-only file system") || a.Fields["reason"] != cause ||
		a.Fields["consecutive_rounds"] != "2" || !strings.Contains(a.Fields["event_sources"], ebpfprovider.SourceFileCreate) {
		t.Fatalf("alert = %+v", a)
	}
	// Still unresolved an interval later: reminded once more.
	alerts, _ := tr.round(canarySources, res, nil, false, now.Add(canaryInconclusiveInterval))
	if kinds(alerts)["canary-inconclusive"] != 1 {
		t.Fatalf("no reminder after the interval: %+v", alerts)
	}
}

// A single inconclusive round (e.g. a starved host once) is not reported.
func TestCanarySingleInconclusiveRoundIsQuiet(t *testing.T) {
	tr := newCanaryTracker()
	now := time.Now()
	res := ebpfprovider.CanaryResult{Inconclusive: map[string]string{ebpfprovider.SourceNetConnect: "x"}}
	for i := 0; i < 5; i++ {
		alerts, restart := tr.round(canarySources, res, nil, false, now)
		if len(alerts) != 0 || restart {
			t.Fatalf("round %d: %+v %v", i, alerts, restart)
		}
		// Alternating with passing rounds: the streak never reaches 2.
		if alerts, _ := tr.round(canarySources, ebpfprovider.CanaryResult{}, nil, false, now); len(alerts) != 0 {
			t.Fatalf("passing round alerted: %+v", alerts)
		}
		now = now.Add(canaryInterval)
	}
}

// The helper could not be started at all (fork failed, pid limit, ...):
// every source is inconclusive, grouped into one alert per cause.
func TestCanaryRunErrorIsInconclusive(t *testing.T) {
	tr := newCanaryTracker()
	now := time.Now()
	err := errors.New("starting canary: fork/exec /proc/self/exe: resource temporarily unavailable")
	var alerts []ebpfprovider.TamperAlert
	for i := 0; i < 3; i++ {
		a, restart := tr.round(canarySources, ebpfprovider.CanaryResult{}, err, false, now)
		if restart {
			t.Fatal("run error restarted Aurora")
		}
		alerts = append(alerts, a...)
		now = now.Add(canaryInterval)
	}
	if len(alerts) != 1 || alerts[0].Kind != "canary-inconclusive" ||
		!strings.Contains(alerts[0].Message, "resource temporarily unavailable") {
		t.Fatalf("alerts = %+v", alerts)
	}
	for _, s := range canarySources {
		if !strings.Contains(alerts[0].Fields["event_sources"], s) {
			t.Errorf("%s not named in %q", s, alerts[0].Fields["event_sources"])
		}
	}
}

// A genuinely blinded source still raises critical alerts and restarts
// Aurora after blindRestartAfter rounds.
func TestCanaryBlindSourceStillRestarts(t *testing.T) {
	tr := newCanaryTracker()
	res := ebpfprovider.CanaryResult{Missing: []string{ebpfprovider.SourceFileCreate}}
	now := time.Now()
	alerts, restart := tr.round(canarySources, res, nil, false, now)
	if restart || kinds(alerts)["blind-source"] != 1 || alerts[0].Severity != ebpfprovider.SeverityCritical {
		t.Fatalf("round 1: %+v %v", alerts, restart)
	}
	alerts, restart = tr.round(canarySources, res, nil, false, now.Add(canaryInterval))
	if !restart || kinds(alerts)["blind-source"] != 1 {
		t.Fatalf("round 2: %+v %v, want restart", alerts, restart)
	}
}

// An inconclusive round between two blind rounds neither ends nor extends
// the streak (otherwise killing the helper every other round would hide a
// blinded source); a passing round ends it.
func TestCanaryInconclusiveKeepsBlindStreak(t *testing.T) {
	src := ebpfprovider.SourceFileCreate
	blind := ebpfprovider.CanaryResult{Missing: []string{src}}
	unverified := ebpfprovider.CanaryResult{Inconclusive: map[string]string{src: "the canary helper was killed"}}
	now := time.Now()

	tr := newCanaryTracker()
	for i, res := range []ebpfprovider.CanaryResult{blind, unverified, blind} {
		_, restart := tr.round(canarySources, res, nil, false, now)
		if restart != (i == 2) {
			t.Fatalf("round %d: restart=%v", i, restart)
		}
	}
	tr = newCanaryTracker()
	for i, res := range []ebpfprovider.CanaryResult{blind, {}, blind} {
		if _, restart := tr.round(canarySources, res, nil, false, now); restart {
			t.Fatalf("round %d: a passing round must end the streak", i)
		}
	}
}

// Rounds with kernel event loss still don't count (unchanged).
func TestCanaryLossyRoundDoesNotCount(t *testing.T) {
	tr := newCanaryTracker()
	res := ebpfprovider.CanaryResult{Missing: []string{ebpfprovider.SourceNetConnect}}
	for i := 0; i < 3; i++ {
		alerts, restart := tr.round(canarySources, res, nil, true, time.Now())
		if restart || len(alerts) != 0 {
			t.Fatalf("round %d: %+v %v", i, alerts, restart)
		}
	}
}

func TestCanaryProbeDirsPreferRuntimeDir(t *testing.T) {
	dirs := canaryProbeDirs()
	if len(dirs) == 0 || dirs[0] != "/run/aurora-linux" {
		t.Fatalf("dirs = %v", dirs)
	}
	if len(dirs) < 2 {
		t.Fatalf("no fallback: %v", dirs)
	}
}

// A tamper alert is an assessment in the THOR format, scored and levelled
// from its severity like a Sigma match: a consumer that looks for assessments
// must see it, and meta.level must not be the Error that marks an internal
// error.
func TestTamperAlertIsAThorAssessment(t *testing.T) {
	for _, tc := range []struct {
		severity string
		score    int64
		level    thorlog.LogLevel
	}{
		{ebpfprovider.SeverityCritical, 90, thorlog.Alert},
		{ebpfprovider.SeverityHigh, 75, thorlog.Alert},
		{ebpfprovider.SeverityMedium, 60, thorlog.Warning},
		{"bogus", 75, thorlog.Alert}, // unknown severities alert as high
	} {
		var out bytes.Buffer
		logger := log.New()
		logger.SetOutput(&out)
		logger.SetFormatter(thorv3.NewFormatter())
		g := &tamperGuard{logger: logger}
		g.alert(ebpfprovider.TamperAlert{
			Time: time.Now(), Kind: "signal", Severity: tc.severity,
			Message: "SIGKILL sent to Aurora by kill (pid 4242, uid 0)",
			Fields:  map[string]string{"actor_pid": "4242", "actor_comm": "kill", "signal": "SIGKILL"},
		})
		ev, err := parser.ParseEvent(out.Bytes())
		if err != nil {
			t.Fatalf("%s: not a THOR event: %v\n%s", tc.severity, err, out.String())
		}
		a, ok := ev.(*thorlog.Assessment)
		if !ok {
			t.Fatalf("%s: tamper alert is a %T, want an assessment:\n%s", tc.severity, ev, out.String())
		}
		if a.Meta.Lvl != tc.level || a.Score != tc.score || a.Meta.Mod != "Tamper" {
			t.Errorf("%s: level %s, score %d, module %s; want %s, %d, Tamper", tc.severity, a.Meta.Lvl, a.Score, a.Meta.Mod, tc.level, tc.score)
		}
		if !strings.Contains(a.Text, "SIGKILL sent to Aurora") || len(a.Reasons) != 1 ||
			a.Reasons[0].Class != thorlog.ClassInternalHeuristic || a.Reasons[0].Signature.Type != thorlog.Internal {
			t.Errorf("%s: message %q, reasons %+v", tc.severity, a.Text, a.Reasons)
		}
		entry, ok := a.Subject.(*thorlog.AuditLogEntry)
		if !ok || entry.Entry.Find("actor_pid") == nil || entry.Entry.Find("tamper_kind") == nil {
			t.Errorf("%s: subject = %#v, want the alert's fields", tc.severity, a.Subject)
		}
	}
}
