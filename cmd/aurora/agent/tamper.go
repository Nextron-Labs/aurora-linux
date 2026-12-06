package agent

import (
	"fmt"
	"github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	ebpfprovider "github.com/Nextron-Labs/aurora-linux/lib/provider/ebpf"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	log "github.com/sirupsen/logrus"
)

// Tamper protection modes for Parameters.TamperProtection.
const (
	TamperOff     = "off"
	TamperDetect  = "detect"
	TamperEnforce = "enforce"

	tamperStatePath    = "/run/aurora-linux/state"
	tamperScanInterval = 10 * time.Second
	canaryInterval     = 30 * time.Second
	canaryTimeout      = 5 * time.Second
	// canaryMaxBacklog bounds how long a round waits for a backlogged
	// reader to reach the canary's events before reporting pipeline lag.
	canaryMaxBacklog  = 60 * time.Second
	lossCheckInterval = 5 * time.Second
	lossAlertInterval = 30 * time.Second
	lossHighThreshold = 1000
	// blindRestartAfter consecutive silent canary rounds make Aurora exit
	// non-zero so the service manager restarts it with fresh eBPF programs.
	// Inconclusive rounds (the canary could not exercise a source) do not
	// count.
	blindRestartAfter = 2
	// canaryInconclusiveAfter consecutive inconclusive rounds for a source
	// raise a canary-inconclusive alert, at most once per
	// canaryInconclusiveInterval for that source.
	canaryInconclusiveAfter    = 2
	canaryInconclusiveInterval = time.Hour
)

// ResolveTamperMode returns the validated tamper protection mode.
func (p Parameters) ResolveTamperMode() (string, error) {
	switch m := strings.ToLower(strings.TrimSpace(p.TamperProtection)); m {
	case "":
		return TamperDetect, nil
	case TamperOff, TamperDetect, TamperEnforce:
		return m, nil
	default:
		return "", fmt.Errorf("--tamper-protection must be one of: off, detect, enforce (got %q)", p.TamperProtection)
	}
}

// tamperGuard bundles the anti-tamper components.
type tamperGuard struct {
	prevStart time.Time
	logger    *log.Logger
	sensor    *ebpfprovider.TamperSensor
	watcher   *ebpfprovider.BPFWatcher
	canary    *ebpfprovider.Canary
	state     ebpfprovider.RunState
	stop      chan struct{}
	wg        sync.WaitGroup
	exit      func(code int)
}

// alert writes a tamper alert to the same sinks as Sigma matches.
func (g *tamperGuard) alert(a ebpfprovider.TamperAlert) {
	// Unknown severities alert as high, as before.
	level, ok := logging.ParseAlertLevel(a.Severity)
	if !ok {
		level = logging.LevelHigh
	}
	fields := log.Fields{
		"alert_type":      "tamper",
		"tamper_kind":     a.Kind,
		"tamper_severity": a.Severity,
		logging.LevelKey:  level,
	}
	clean := make(map[string]string, len(a.Fields)+2)
	for k, v := range a.Fields {
		if k == "actor_cmdline" {
			v = sigma.SanitizeCmdline(v) // never log secrets passed on a command line
		}
		logging.AddEventField(fields, k, v)
		clean[k] = v
	}
	clean["tamper_kind"] = a.Kind
	clean["tamper_severity"] = a.Severity
	message := "Aurora tamper alert: " + a.Message
	fields[thorv3.PayloadField] = tamperPayload(a, level, message, clean)
	entry := log.Entry{Logger: g.logger, Data: fields, Time: a.Time}
	entry.Log(level.LogLevel(), message)
}

// tamperPayload makes a tamper alert a THOR assessment, scored like a Sigma
// match of the same level: a critical tamper alert is an Alert, a medium one
// a Warning. fields are the alert's fields, already redacted for logging.
func tamperPayload(a ebpfprovider.TamperAlert, level logging.AlertLevel, message string, fields map[string]string) *thorv3.Payload {
	score := thorv3.ScoreForSigmaLevel(string(level))
	return &thorv3.Payload{
		Module:    "Tamper",
		Message:   message,
		EventTime: a.Time,
		Fields:    fields,
		Score:     score,
		Reasons: []thorv3.Reason{{
			Summary: "Aurora tamper protection: " + a.Kind,
			Signature: thorv3.Signature{
				Score:       score,
				Class:       thorv3.ClassInternalHeuristic,
				Rulename:    "Aurora tamper protection: " + a.Kind,
				Description: a.Message,
				Internal:    true,
			},
		}},
	}
}

// startTamperProtection hardens the process and starts the sensors. It never
// fails startup: problems are logged and the available layers keep running.
// hostPID is Aurora's pid as the kernel sees it (root pid namespace), managerPID
// its parent's (the service manager's when Aurora runs as a service; 0 if
// unknown).
func (a *Agent) startTamperProtection(mode string, logger *log.Logger, hostPID, managerPID uint32) {
	if mode == TamperOff {
		return
	}
	for _, err := range ebpfprovider.HardenSelf() {
		log.WithError(err).Warn("Self-hardening step failed")
	}
	// Signals whose default action would kill Aurora but that nothing
	// legitimate sends it; attempts are still reported by the sensor.
	signal.Ignore(syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGALRM, syscall.SIGVTALRM,
		syscall.SIGPROF, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGTSTP)

	g := &tamperGuard{
		logger: logger,
		// The probe file goes to Aurora's runtime directory (writable for the
		// daemon: systemd's RuntimeDirectory), else to the temp directory.
		canary: &ebpfprovider.Canary{AuroraPid: hostPID, ProbeDirs: canaryProbeDirs()},
		state:  ebpfprovider.RunState{Path: tamperStatePath},
		stop:   make(chan struct{}),
		exit: func(code int) {
			a.closeNetworkSinks() // the blind-source alert is still queued
			os.Exit(code)
		},
	}
	prev := g.state.Begin()

	sensor, err := ebpfprovider.NewTamperSensor(hostPID, mode == TamperEnforce)
	if err != nil {
		log.WithError(err).Warn("Tamper sensor unavailable; signal/ptrace/bpf tamper detection disabled")
	} else {
		sensor.SetServiceManager(managerPID)
		g.sensor = sensor
		if mode == TamperEnforce {
			if e := sensor.EnforceError(); e != nil {
				log.WithError(e).Warn("Tamper enforcement unavailable; falling back to detection only")
			} else {
				log.Info("Tamper enforcement active (BPF-LSM): signals, ptrace, control files and Aurora's eBPF objects are protected")
			}
		}
	}

	if prev.SelfExit != "" {
		g.alert(ebpfprovider.TamperAlert{
			Time: time.Now(), Kind: "previous-self-restart", Severity: ebpfprovider.SeverityHigh,
			Message: fmt.Sprintf("the previous Aurora instance (pid %d) exited to restart its sensors (reason: %s)",
				prev.SelfExitPid, prev.SelfExit),
			Fields: map[string]string{"previous_pid": fmt.Sprint(prev.SelfExitPid), "reason": prev.SelfExit},
		})
	}
	if prev.UncleanPid != 0 {
		a2 := ebpfprovider.TamperAlert{
			Time: time.Now(), Kind: "unclean-previous-exit", Severity: ebpfprovider.SeverityHigh,
			Message: fmt.Sprintf("the previous Aurora instance (pid %d) did not shut down cleanly: it may have been killed", prev.UncleanPid),
			Fields:  map[string]string{"previous_pid": fmt.Sprint(prev.UncleanPid)},
		}
		if sensor != nil {
			if f := sensor.PreviousFatal(); f != nil {
				a2.Severity = ebpfprovider.SeverityCritical
				a2.Message = fmt.Sprintf("the previous Aurora instance was killed with %s by %s (pid %d, uid %d)",
					f.Signal, f.ActorComm, f.ActorPid, f.ActorUID)
				a2.Fields["actor_pid"] = fmt.Sprint(f.ActorPid)
				a2.Fields["actor_uid"] = fmt.Sprint(f.ActorUID)
				a2.Fields["actor_comm"] = f.ActorComm
				a2.Fields["signal"] = f.Signal
				a2.Fields["killed_at"] = f.Time.UTC().Format(time.RFC3339Nano)
			}
		}
		g.alert(a2)
	}

	// Protect Aurora's own BPF objects and control files.
	own := a.listener.OwnObjects()
	if sensor != nil {
		own.Merge(sensor.OwnObjects())
		sensor.ProtectObjects(own)
		sensor.ProtectInodes(ebpfprovider.ControlFileKeys())
		g.wg.Add(1)
		go func() { defer g.wg.Done(); sensor.Run(g.alert) }()
	}

	g.watcher = ebpfprovider.NewBPFWatcher(own.Programs)
	g.prevStart = prev.PrevStart
	g.wg.Add(3)
	go g.scanLoop()
	go g.canaryLoop(a.listener)
	go g.lossLoop(a.listener)

	a.tamper.Store(g)
	log.WithField("mode", mode).Info("Tamper protection started")
}

func (g *tamperGuard) scanLoop() {
	defer g.wg.Done()
	baseline := true
	t := time.NewTicker(tamperScanInterval)
	defer t.Stop()
	for {
		// At start-up, programs loaded since the previous instance started
		// (e.g. during a restart gap) are reported, older ones inventoried.
		if err := g.watcher.Scan(baseline, g.prevStart, g.alert); err != nil {
			log.WithError(err).Debug("eBPF program inventory failed")
		}
		baseline = false
		select {
		case <-g.stop:
			return
		case <-t.C:
		}
	}
}

// lossLoop turns kernel ring-buffer overflows into alerts. Flooding the
// agent with events is a way to blind it; the lost counters tell us.
func (g *tamperGuard) lossLoop(l *ebpfprovider.Listener) {
	defer g.wg.Done()
	var last uint64
	var pending uint64
	var lastAlert time.Time
	t := time.NewTicker(lossCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-t.C:
		}
		total := l.LostEvents()
		if g.sensor != nil {
			total += g.sensor.Lost()
		}
		if total > last {
			pending += total - last
		}
		last = total
		if pending == 0 || time.Since(lastAlert) < lossAlertInterval {
			continue
		}
		sev := ebpfprovider.SeverityMedium
		if pending >= lossHighThreshold {
			sev = ebpfprovider.SeverityHigh
		}
		g.alert(ebpfprovider.TamperAlert{
			Time: time.Now(), Kind: "event-loss", Severity: sev,
			Message: fmt.Sprintf("%d kernel events were dropped (ring buffer overflow): an event flood can hide malicious activity", pending),
			Fields:  map[string]string{"events_lost": fmt.Sprint(pending), "events_lost_total": fmt.Sprint(total)},
		})
		pending, lastAlert = 0, time.Now()
	}
}

// canaryProbeDirs returns where the canary helper creates its probe file:
// the runtime directory of the tamper state, then the temp directory.
func canaryProbeDirs() []string {
	dirs := []string{filepath.Dir(tamperStatePath)}
	if tmp := filepath.Clean(os.TempDir()); tmp != dirs[0] {
		dirs = append(dirs, tmp)
	}
	return dirs
}

func (g *tamperGuard) canaryLoop(l *ebpfprovider.Listener) {
	defer g.wg.Done()
	select {
	case <-g.stop:
		return
	case <-time.After(10 * time.Second):
	}
	tr := newCanaryTracker()
	t := time.NewTicker(canaryInterval)
	defer t.Stop()
	for {
		lostBefore := l.LostEvents()
		sources := l.ActiveSources()
		res, err := g.canary.Check(sources, canaryTimeout, canaryMaxBacklog, l.SourceProgress, g.stop)
		lossy := l.LostEvents() != lostBefore
		alerts, restart := tr.round(sources, res, err, lossy, time.Now())
		for _, a := range alerts {
			g.alert(a)
		}
		if restart {
			log.Error("Event source still blind; exiting so the service manager can restart Aurora with fresh eBPF programs")
			g.state.SelfExit("blind-source")
			g.exit(75)
		}
		select {
		case <-g.stop:
			return
		case <-t.C:
		}
	}
}

// canaryTracker turns canary rounds into alerts and the decision to restart.
type canaryTracker struct {
	silent     map[string]int       // consecutive rounds a source was blind
	unverified map[string]int       // consecutive inconclusive rounds per source
	warned     map[string]time.Time // last canary-inconclusive alert per source
}

func newCanaryTracker() *canaryTracker {
	return &canaryTracker{silent: map[string]int{}, unverified: map[string]int{}, warned: map[string]time.Time{}}
}

// round evaluates one canary round over sources. err means the round could
// not run at all; lossy that kernel events were dropped during it. It returns
// the alerts to raise and whether Aurora must exit so the service manager
// restarts it with fresh eBPF programs.
func (t *canaryTracker) round(sources []string, res ebpfprovider.CanaryResult, err error, lossy bool,
	now time.Time) (alerts []ebpfprovider.TamperAlert, restart bool) {
	if err != nil {
		// Nothing was exercised: no source can be verified this round.
		res = ebpfprovider.CanaryResult{Inconclusive: map[string]string{}}
		for _, s := range sources {
			res.Inconclusive[s] = "the canary helper could not be run: " + err.Error()
		}
	}
	if len(res.Lagging) > 0 {
		// Not blind: the reader is still working through older events.
		// Detection is delayed, which matters, but restarting would only
		// make it worse.
		alerts = append(alerts, ebpfprovider.TamperAlert{
			Time: now, Kind: "pipeline-lag", Severity: ebpfprovider.SeverityHigh,
			Message: fmt.Sprintf("event processing is more than %s behind for %v: detections are delayed (host overloaded or event flood)",
				canaryMaxBacklog, res.Lagging),
			Fields: map[string]string{"event_sources": fmt.Sprint(res.Lagging)},
		})
	}
	alerts = append(alerts, t.inconclusive(res.Inconclusive, now)...)

	missing := res.Missing
	if len(missing) > 0 && lossy {
		// Kernel events were dropped during the round (flood): the canary
		// may have been among them. Report, but do not treat it as proof of
		// blinding (an event flood must not be able to force restart
		// loops). event-loss alerts cover the flood.
		log.WithField("missing", missing).Debug("Tamper canary inconclusive: events were lost during the round")
		return alerts, false
	}
	if len(missing) == 0 && len(res.Lagging) == 0 && len(res.Inconclusive) == 0 {
		log.WithField("sources", sources).Debug("Tamper canary passed")
	}
	blind := map[string]bool{}
	for _, s := range missing {
		blind[s] = true
		t.silent[s]++
		alerts = append(alerts, ebpfprovider.TamperAlert{
			Time: now, Kind: "blind-source", Severity: ebpfprovider.SeverityCritical,
			Message: fmt.Sprintf("event source %s delivered no canary event: monitoring is blind (eBPF program detached or altered?)", s),
			Fields:  map[string]string{"event_source": s, "consecutive_failures": fmt.Sprint(t.silent[s])},
		})
		if t.silent[s] >= blindRestartAfter {
			restart = true
		}
	}
	// A verified source ends its streak; an inconclusive round neither
	// extends nor ends it.
	for s := range t.silent {
		if _, unverified := res.Inconclusive[s]; !blind[s] && !unverified {
			delete(t.silent, s)
		}
	}
	return alerts, restart
}

// inconclusive tracks sources the canary could not verify. Repeated
// inconclusive rounds raise a medium alert naming the cause (rate-limited):
// no evidence of tampering, but a blinded source would go unnoticed.
func (t *canaryTracker) inconclusive(causes map[string]string, now time.Time) []ebpfprovider.TamperAlert {
	for s := range t.unverified {
		if _, ok := causes[s]; !ok {
			delete(t.unverified, s)
		}
	}
	due := map[string][]string{} // cause -> sources
	for s, cause := range causes {
		t.unverified[s]++
		if t.unverified[s] < canaryInconclusiveAfter {
			log.WithFields(log.Fields{"event_source": s, "reason": cause}).Debug("Tamper canary inconclusive")
			continue
		}
		if last, ok := t.warned[s]; ok && now.Sub(last) < canaryInconclusiveInterval {
			continue
		}
		t.warned[s] = now
		due[cause] = append(due[cause], s)
	}
	var alerts []ebpfprovider.TamperAlert
	for _, cause := range slices.Sorted(maps.Keys(due)) {
		srcs := due[cause]
		slices.Sort(srcs)
		rounds := 0
		for _, s := range srcs {
			rounds = max(rounds, t.unverified[s])
		}
		alerts = append(alerts, ebpfprovider.TamperAlert{
			Time: now, Kind: "canary-inconclusive", Severity: ebpfprovider.SeverityMedium,
			Message: fmt.Sprintf("the canary self-test could not verify %v for %d rounds in a row: %s "+
				"(no evidence of tampering, but a blinded event source would go unnoticed)", srcs, rounds, cause),
			Fields: map[string]string{"event_sources": fmt.Sprint(srcs), "reason": cause,
				"consecutive_rounds": fmt.Sprint(rounds)},
		})
	}
	return alerts
}

func (g *tamperGuard) close() {
	close(g.stop)
	if g.sensor != nil {
		g.sensor.Close()
	}
	g.wg.Wait()
	g.state.End()
}
