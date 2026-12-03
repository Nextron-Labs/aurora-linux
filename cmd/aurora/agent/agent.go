package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/consumer/ioc"
	"github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
	"github.com/Nextron-Labs/aurora-linux/lib/distributor"
	"github.com/Nextron-Labs/aurora-linux/lib/dnscache"
	"github.com/Nextron-Labs/aurora-linux/lib/enrichment"
	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	auditprovider "github.com/Nextron-Labs/aurora-linux/lib/provider/audit"
	ebpfprovider "github.com/Nextron-Labs/aurora-linux/lib/provider/ebpf"
	syslogprovider "github.com/Nextron-Labs/aurora-linux/lib/provider/syslog"
	"github.com/Nextron-Labs/aurora-linux/lib/thorv3"
	log "github.com/sirupsen/logrus"
)

// Agent orchestrates the lifecycle of the Aurora Linux detection agent.
type Agent struct {
	params         Parameters
	thorFormatter  *thorv3.Formatter
	listener       *ebpfprovider.Listener
	auditProvider  *auditprovider.AuditProvider
	syslogProvider *syslogprovider.Provider
	dnsSniffer     *dnscache.Sniffer
	dist           *distributor.Distributor
	consumer       *sigma.SigmaConsumer
	ioc            *ioc.Consumer
	correlator     *enrichment.Correlator
	enricher       *enrichment.EventEnricher
	statsStop      chan struct{}
	statsDone      chan struct{}
	logFile        *os.File
	closers        []func() error
	netSinks       []*networkSink // --tcp-target, --udp-target; for their drop counts
	pprofSrv       *http.Server
	pprofAddr      string
	tamper         atomic.Pointer[tamperGuard]
	// providers tracks every provider's event loop (eBPF, audit log,
	// syslog) so consumers are only closed after their callbacks returned.
	providers sync.WaitGroup
}

// New creates a new agent from the given parameters.
func New(params Parameters) *Agent {
	return &Agent{params: params}
}

// Run initializes all components and starts the event processing loop.
// It blocks until a SIGINT or SIGTERM is received.
func (a *Agent) Run() error {
	// Configure logging
	sigmaLogger, err := a.configureLogging()
	if err != nil {
		return fmt.Errorf("configuring logging: %w", err)
	}
	defer a.closeOutputs()

	if a.params.LowPrio && !a.params.DryRun {
		if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10); err != nil {
			log.WithError(err).Warn("Failed to lower process priority; continuing with default priority")
		} else {
			log.Info("Process priority lowered")
		}
	}

	auditMode, err := a.params.ResolveAuditMode()
	if err != nil {
		return err
	}
	tamperMode, err := a.params.ResolveTamperMode()
	if err != nil {
		return err
	}

	a.printWelcomeBanner()
	if a.params.DryRun {
		log.Info("Aurora Linux dry run: checking the configuration, Sigma rules and IOCs; no events are collected")
	} else {
		log.Info("Aurora Linux detection agent starting")
	}
	log.WithFields(log.Fields{
		"rules":             a.params.RuleDirs,
		"filename_iocs":     a.params.FilenameIOCPath,
		"c2_iocs":           a.params.C2IOCPath,
		"ringbuf_pages":     a.params.RingBufSizePages,
		"correlation_cache": a.params.CorrelationCacheSize,
		"correlation_mb":    a.params.CorrelationCacheMB,
		"min_level":         a.params.MinLevel,
		"sigma_no_collapse": a.params.SigmaNoCollapseWS,
		"process_exclude":   a.params.ProcessExclude,
		"trace":             a.params.Trace,
		"no_stdout":         a.params.NoStdout,
		"tcp_target":        a.params.TCPTarget,
		"udp_target":        a.params.UDPTarget,
		"pprof_listen":      a.params.PprofListen,
		"audit_mode":        auditMode,
		"tamper_protection": tamperMode,
		"syslog_files":      a.params.SyslogFiles,
		"syslog_journal":    a.params.SyslogJournal,
	}).Info("Configuration")

	if a.params.RingBufSizePages != DefaultParameters().RingBufSizePages {
		log.WithField("ringbuf_pages", a.params.RingBufSizePages).Warn(
			"--ringbuf-size is currently informational and not applied at runtime",
		)
	}

	if !a.params.DryRun {
		applyGoMemoryLimit("/proc/self/cgroup", "/sys/fs/cgroup")
		if err := a.startPprofEndpoint(); err != nil {
			return err
		}
	}

	// Create correlator
	a.correlator, err = enrichment.NewCorrelatorWithBudget(a.params.CorrelationCacheSize, int64(a.params.CorrelationCacheMB)<<20)
	if err != nil {
		return fmt.Errorf("creating correlator: %w", err)
	}

	// Create enricher and register enrichments
	a.enricher = enrichment.NewEventEnricher()
	distributor.RegisterLinuxEnrichments(a.enricher, a.correlator)

	// Create distributor
	a.dist = distributor.New(a.enricher, a.correlator)

	// Create and initialize Sigma consumer
	a.consumer = sigma.New(sigma.Config{
		RuleDirs:          a.params.RuleDirs,
		Logger:            sigmaLogger,
		ThrottleRate:      a.params.ThrottleRate,
		ThrottleBurst:     a.params.ThrottleBurst,
		MinLevel:          a.params.MinLevel,
		NoCollapseWS:      a.params.SigmaNoCollapseWS,
		StrictRules:       a.params.StrictRules,
		LogsourceServices: logsourceServices(auditMode, a.syslogEnabled()),
		FieldKnown:        fieldCatalog(auditMode, a.syslogEnabled()),
		ServiceHint:       serviceHint,
	})

	if err := a.consumer.Initialize(); err != nil {
		return fmt.Errorf("initializing Sigma consumer: %w", err)
	}
	a.dist.RegisterConsumer(a.consumer)

	// Load Sigma rules if rule directories are specified
	if len(a.params.RuleDirs) > 0 {
		if err := a.consumer.InitializeWithRules(a.params.RuleDirs); err != nil {
			return fmt.Errorf("loading Sigma rules: %w", err)
		}
	}

	a.ioc = ioc.New(ioc.Config{
		FilenameIOCPath:     a.params.FilenameIOCPath,
		C2IOCPath:           a.params.C2IOCPath,
		FilenameIOCRequired: strings.TrimSpace(a.params.FilenameIOCPath) != "",
		C2IOCRequired:       strings.TrimSpace(a.params.C2IOCPath) != "",
		Logger:              sigmaLogger,
	})
	if err := a.ioc.Initialize(); err != nil {
		return fmt.Errorf("initializing IOC consumer: %w", err)
	}
	a.dist.RegisterConsumer(a.ioc)

	if a.params.DryRun {
		return a.finishDryRun()
	}

	// Tracepoints need tracefs, which containers and minimal init systems may
	// not mount. This must happen before the first tracepoint is attached.
	if err := ebpfprovider.EnsureTracefs(); err != nil {
		log.WithError(err).Warn("Monitors that use tracepoints will fail; mount tracefs with: mount -t tracefs nodev /sys/kernel/tracing")
	}

	// Aurora's pid as the kernel sees it (differs inside a pid namespace);
	// all BPF self-exclusion and protection maps are keyed by it.
	hostPID, managerPID, err := ebpfprovider.DiscoverHostPIDs()
	if err != nil {
		log.WithError(err).Debug("Host pid discovery failed; assuming no pid namespace")
	}

	// Create and initialize eBPF listener
	a.listener = ebpfprovider.NewListener(a.correlator)
	a.listener.SetHostPID(hostPID)

	// DNS correlation: network events get DestinationHostname from the DNS
	// responses seen on this host, so C2 domain IOCs and Sigma rules on
	// host names can match.
	dnsCache := dnscache.New(0)
	if sn, err := dnscache.Start(dnsCache); err != nil {
		log.WithError(err).Warn("DNS correlation unavailable (needs CAP_NET_RAW): network events have no DestinationHostname, so C2 domain IOCs cannot match")
	} else {
		a.dnsSniffer = sn
		a.listener.SetHostnameLookup(dnsCache.Lookup)
		log.Info("DNS correlation active: network events get DestinationHostname from the DNS responses seen on this host")
	}

	// Enable all sources (errors are checked during Initialize)
	_ = a.listener.AddSource(ebpfprovider.SourceProcessExec)
	_ = a.listener.AddSource(ebpfprovider.SourceFileCreate)
	_ = a.listener.AddSource(ebpfprovider.SourceNetConnect)
	_ = a.listener.AddSource(ebpfprovider.SourceBpfEvent)
	if auditMode == AuditModeEBPF || auditMode == AuditModeBoth {
		// Native replacement for auditd: synthesise the auditd records the
		// Sigma linux/auditd rules match on.
		_ = a.listener.AddSource(ebpfprovider.SourceAudit)
	}

	if err := a.listener.Initialize(); err != nil {
		return fmt.Errorf("initializing eBPF listener: %w", err)
	}

	log.Info("eBPF listener initialized, starting event collection")

	// Legacy mode: tail auditd log files instead of using the eBPF records.
	if auditMode == AuditModeEBPF && len(a.params.AuditLogFiles) > 0 {
		log.Warn("--audit-log is ignored with --audit-mode ebpf; use --audit-mode auditd or both")
	}
	if auditMode == AuditModeAuditd || auditMode == AuditModeBoth {
		files := a.params.AuditLogFiles
		if len(files) == 0 {
			files = []string{DefaultAuditLogPath}
		}
		a.auditProvider = auditprovider.New(files...)
		_ = a.auditProvider.AddSource(auditprovider.SourceAuditd)

		if err := a.auditProvider.Initialize(); err != nil {
			return fmt.Errorf("initializing audit provider: %w", err)
		}
		log.WithField("files", files).Info("Audit log provider initialized")
	}

	// Start stats reporting
	if a.params.StatsInterval > 0 {
		a.statsStop = make(chan struct{})
		a.statsDone = make(chan struct{})
		go a.reportStats(a.statsStop, a.statsDone)
	}

	// Handle signals for graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	if a.syslogEnabled() {
		a.syslogProvider = syslogprovider.New(a.params.SyslogFiles, a.params.SyslogJournal)
		if err := a.syslogProvider.Initialize(); err != nil {
			return fmt.Errorf("initializing syslog provider: %w", err)
		}
		a.providers.Add(1)
		go func() {
			defer a.providers.Done()
			a.syslogProvider.SendEvents(func(event provider.Event) {
				if a.params.Trace {
					a.traceEvent(event)
				}
				a.dist.HandleEvent(event)
			})
		}()
	}

	a.startTamperProtection(tamperMode, sigmaLogger, hostPID, managerPID)

	// Start event collection in goroutines
	a.providers.Add(1)
	go func() {
		defer a.providers.Done()
		a.listener.SendEvents(func(event provider.Event) {
			if a.isCanaryEvent(event) {
				return
			}
			if a.params.Trace {
				a.traceEvent(event)
			}
			if a.shouldExcludeEvent(event) {
				return
			}
			a.dist.HandleEvent(event)
		})
	}()

	// Start audit provider event collection if enabled
	if a.auditProvider != nil {
		a.providers.Add(1)
		go func() {
			defer a.providers.Done()
			a.auditProvider.SendEvents(func(event provider.Event) {
				if a.isCanaryEvent(event) {
					return
				}
				if a.params.Trace {
					a.traceEvent(event)
				}
				if a.shouldExcludeEvent(event) {
					return
				}
				a.dist.HandleEvent(event)
			})
		}()
	}

	// Wait for signal
	sig := <-sigCh
	log.WithField("signal", sig).Info("Received shutdown signal")
	if a.tamper.Load() != nil {
		// Give the tamper sensor a moment to report who sent the signal.
		time.Sleep(300 * time.Millisecond)
	}

	// Graceful shutdown: providers first, then wait until their event
	// callbacks have returned before consumers are closed.
	a.shutdown()

	log.Info("Aurora Linux detection agent stopped")
	return nil
}

// finishDryRun ends a dry run after the rules and IOC files were loaded. It
// fails if a rule or an IOC line could not be loaded; each one was named in a
// warning. Rules that load but can never match on this host only fail it with
// --strict-rules, which already stopped the run while loading them.
func (a *Agent) finishDryRun() error {
	failedRules := a.consumer.FailedRules()
	skippedIOCs := a.ioc.SkippedLines()
	if failedRules > 0 || skippedIOCs > 0 {
		return fmt.Errorf("dry run failed: %d Sigma rule(s) and %d IOC line(s) could not be loaded (each is named in a warning above)",
			failedRules, skippedIOCs)
	}
	log.Info("Dry run passed: the configuration, Sigma rules and IOC files load; exiting without collecting events")
	return nil
}

// providerDrainTimeout bounds how long shutdown waits for the providers'
// event loops to return after they were closed.
const providerDrainTimeout = 10 * time.Second

// waitProviders waits until every provider's event loop returned, so no
// callback runs into closed consumers or outputs.
func (a *Agent) waitProviders(timeout time.Duration) {
	done := make(chan struct{})
	go func() { a.providers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		log.Warn("Event providers did not stop in time; closing consumers anyway")
	}
}

// shutdown performs a graceful shutdown of all components.
func (a *Agent) shutdown() {
	log.Info("Shutting down...")

	if a.statsStop != nil {
		close(a.statsStop)
		a.statsStop = nil
	}
	if a.statsDone != nil {
		<-a.statsDone
		a.statsDone = nil
	}
	a.stopPprofEndpoint()
	if g := a.tamper.Swap(nil); g != nil {
		g.close()
	}

	if a.listener != nil {
		if err := a.listener.Close(); err != nil {
			log.WithError(err).Warn("Failed to close eBPF listener cleanly")
		}
	}
	if a.dnsSniffer != nil {
		a.dnsSniffer.Close()
	}
	if a.syslogProvider != nil {
		_ = a.syslogProvider.Close()
	}
	if a.auditProvider != nil {
		if err := a.auditProvider.Close(); err != nil {
			log.WithError(err).Warn("Failed to close audit provider cleanly")
		}
	}
	a.waitProviders(providerDrainTimeout)
	if a.consumer != nil {
		if err := a.consumer.Close(); err != nil {
			log.WithError(err).Warn("Failed to close Sigma consumer cleanly")
		}
	}
	if a.ioc != nil {
		if err := a.ioc.Close(); err != nil {
			log.WithError(err).Warn("Failed to close IOC consumer cleanly")
		}
	}
	// No more alerts: flush the network targets (bounded by their flush
	// timeout) now, so the final statistics include what they dropped.
	a.closeOutputs()

	var processed, sigmaMatches, iocMatches, lost uint64
	if a.dist != nil {
		processed = a.dist.Processed()
	}
	if a.consumer != nil {
		sigmaMatches = a.consumer.Matches()
	}
	if a.ioc != nil {
		iocMatches = a.ioc.Matches()
	}
	if a.listener != nil {
		lost = a.listener.LostEvents()
	}

	fields := log.Fields{
		"events_processed": processed,
		"sigma_matches":    sigmaMatches,
		"ioc_matches":      iocMatches,
		"events_lost":      lost,
	}
	a.addCorrelatorStats(fields)
	a.addAuditStats(fields)
	a.addOutputStats(fields)
	log.WithFields(fields).Info("Final statistics")
}

// addCorrelatorStats reports the parent process cache's entries and the
// memory they hold (an estimate, bounded by --correlation-cache-mb).
func (a *Agent) addCorrelatorStats(fields log.Fields) {
	var size int
	var bytes int64
	if a.correlator != nil {
		size, bytes = a.correlator.Len(), a.correlator.Bytes()
	}
	fields["correlator_size"] = size
	fields["correlator_bytes"] = bytes
}

// addAuditStats reports audit lines dropped as unparseable. events_lost only
// covers the eBPF ring buffers.
func (a *Agent) addAuditStats(fields log.Fields) {
	if a.auditProvider != nil {
		fields["audit_events_lost"] = a.auditProvider.LostEvents()
	}
}

func (a *Agent) startPprofEndpoint() error {
	listenAddr := strings.TrimSpace(a.params.PprofListen)
	if listenAddr == "" {
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("starting pprof endpoint on %q: %w", listenAddr, err)
	}

	a.pprofSrv = srv
	a.pprofAddr = ln.Addr().String()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Error("pprof endpoint stopped unexpectedly")
		}
	}()

	log.WithField("pprof_listen", a.pprofAddr).Info("pprof endpoint enabled")
	return nil
}

func (a *Agent) stopPprofEndpoint() {
	if a.pprofSrv == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := a.pprofSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.WithError(err).Warn("Failed to shut down pprof endpoint cleanly")
	}

	a.pprofSrv = nil
	a.pprofAddr = ""
}

// reportStats periodically logs processing statistics.
func (a *Agent) reportStats(stop <-chan struct{}, done chan<- struct{}) {
	ticker := time.NewTicker(time.Duration(a.params.StatsInterval) * time.Second)
	defer ticker.Stop()
	defer close(done)

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}

		if a.listener == nil || a.dist == nil || a.consumer == nil {
			continue
		}

		lost := a.listener.LostEvents()
		processed := a.dist.Processed()
		sigmaMatches := a.consumer.Matches()
		iocMatches := uint64(0)
		if a.ioc != nil {
			iocMatches = a.ioc.Matches()
		}
		fields := log.Fields{
			"events_processed": processed,
			"sigma_matches":    sigmaMatches,
			"ioc_matches":      iocMatches,
			"events_lost":      lost,
		}
		a.addCorrelatorStats(fields)
		a.addAuditStats(fields)
		a.addOutputStats(fields)
		if a.dnsSniffer != nil {
			fields["dns_responses"], fields["dns_addresses"] = a.dnsSniffer.Stats()
		}

		if processed > 0 && lost > 0 {
			lostPct := float64(lost) / float64(processed+lost) * 100
			fields["lost_pct"] = fmt.Sprintf("%.3f%%", lostPct)
			if lostPct > 1.0 {
				log.WithFields(fields).Warn(
					"Event loss exceeds 1%; reduce event load or tune BPF map sizes at build/deploy time",
				)
				continue
			}
		}

		log.WithFields(fields).Info("Processing statistics")
	}
}

// jsonFormatter returns the JSON formatter chosen by --json-format: THOR v3
// unless "aurora" is asked for. The THOR formatter is created once, so that
// every output carries the same scan_id.
func (a *Agent) jsonFormatter() log.Formatter {
	if strings.EqualFold(strings.TrimSpace(a.params.JSONFormat), jsonFormatAurora) {
		return &logging.JSONFormatter{}
	}
	if a.thorFormatter == nil {
		a.thorFormatter = thorv3.NewFormatter()
	}
	return a.thorFormatter
}

// formatterFor returns the formatter for an output's format (syslog or json).
func (a *Agent) formatterFor(format string) log.Formatter {
	if format == outputFormatJSON {
		return a.jsonFormatter()
	}
	return formatterForOutputFormat(format)
}

// configureLogging sets up the log formatter and output.
func (a *Agent) configureLogging() (*log.Logger, error) {
	rollback := true
	defer func() {
		if rollback {
			a.closeOutputs()
		}
	}()

	if a.params.JSONOutput {
		log.SetFormatter(a.jsonFormatter())
	} else {
		log.SetFormatter(&logging.TextFormatter{})
	}

	if a.params.Verbose || a.params.Trace {
		log.SetLevel(log.DebugLevel)
	} else {
		log.SetLevel(log.InfoLevel)
	}
	log.SetOutput(os.Stderr)

	matchLogger := log.New()
	matchLogger.SetLevel(log.GetLevel())
	matchLogger.SetOutput(os.Stdout)
	if a.params.JSONOutput {
		matchLogger.SetFormatter(a.jsonFormatter())
	} else {
		matchLogger.SetFormatter(&logging.TextFormatter{})
	}
	if a.params.NoStdout {
		matchLogger.SetOutput(io.Discard)
	}

	// A dry run emits no alerts, so it creates no log file and opens no
	// network connection.
	if a.params.DryRun {
		rollback = false
		return matchLogger, nil
	}

	if a.params.LogFile != "" {
		format, err := resolveOutputFormat(a.params.LogFileFormat, a.params.JSONOutput)
		if err != nil {
			return nil, err
		}

		f, err := openSecureLogFile(a.params.LogFile)
		if err != nil {
			return nil, err
		}
		a.logFile = f
		matchLogger.AddHook(&formattedOutputHook{
			formatter: a.formatterFor(format),
			writer:    f,
		})
	}

	if a.params.TCPTarget != "" {
		if err := a.addNetworkSink(matchLogger, "tcp", a.params.TCPTarget, a.params.TCPFormat); err != nil {
			return nil, err
		}
	}

	if a.params.UDPTarget != "" {
		if err := a.addNetworkSink(matchLogger, "udp", a.params.UDPTarget, a.params.UDPFormat); err != nil {
			return nil, err
		}
	}

	rollback = false
	return matchLogger, nil
}

// addNetworkSink sends the match logger's alerts to a TCP or UDP target. The
// sink queues them, so a slow or unreachable target never blocks the event
// readers that log the alerts.
func (a *Agent) addNetworkSink(matchLogger *log.Logger, network, target, formatFlag string) error {
	format, err := resolveOutputFormat(formatFlag, a.params.JSONOutput)
	if err != nil {
		return err
	}
	s, err := newNetworkSink(network, target)
	if err != nil {
		return err
	}
	a.closers = append(a.closers, s.Close)
	a.netSinks = append(a.netSinks, s)
	matchLogger.AddHook(&formattedOutputHook{
		formatter: a.formatterFor(format),
		writer:    s,
	})
	return nil
}

// closeNetworkSinks sends what the TCP and UDP targets still have queued,
// each bounded by its flush timeout. Aurora calls it before it exits on its
// own (tamper.go), so the alert that explains the exit is not lost.
func (a *Agent) closeNetworkSinks() {
	for _, s := range a.netSinks {
		if err := s.Close(); err != nil {
			log.WithError(err).Warn("Failed to close output sink cleanly")
		}
	}
}

// addOutputStats reports the alerts each network target lost because it was
// unreachable or too slow (tcp_alerts_dropped, udp_alerts_dropped).
func (a *Agent) addOutputStats(fields log.Fields) {
	for _, s := range a.netSinks {
		fields[s.network+"_alerts_dropped"] = s.Dropped()
	}
}

func (a *Agent) closeOutputs() {
	for i := len(a.closers) - 1; i >= 0; i-- {
		if err := a.closers[i](); err != nil {
			log.WithError(err).Warn("Failed to close output sink cleanly")
		}
	}
	a.closers = nil
	a.closeLogFile()
}

func (a *Agent) closeLogFile() {
	if a.logFile == nil {
		return
	}

	f := a.logFile
	a.logFile = nil
	log.SetOutput(os.Stderr)
	if err := f.Close(); err != nil {
		log.WithError(err).Warn("Failed to close log file cleanly")
	}
}

func (a *Agent) shouldExcludeEvent(event provider.Event) bool {
	filter := strings.ToLower(strings.TrimSpace(a.params.ProcessExclude))
	if filter == "" {
		return false
	}

	fieldsToCheck := []string{
		"Image",
		"CommandLine",
		"ParentImage",
		"ParentCommandLine",
	}

	for _, key := range fieldsToCheck {
		value := event.Value(key)
		if !value.Valid {
			continue
		}
		if strings.Contains(strings.ToLower(value.String), filter) {
			if a.params.Trace {
				log.WithFields(log.Fields{
					"process_exclude": filter,
					"matched_field":   key,
					"matched_value":   value.String,
					"event_source":    event.Source(),
				}).Debug("Excluded event due to process filter")
			}
			return true
		}
	}

	return false
}

func (a *Agent) traceEvent(event provider.Event) {
	fields := log.Fields{
		"event_provider": event.ID().ProviderName,
		"event_id":       event.ID().EventID,
		"event_source":   event.Source(),
		"event_process":  event.Process(),
		"event_time":     event.Time().UTC().Format(time.RFC3339Nano),
	}
	raw := make(map[string]string, 16)
	event.ForEach(func(key string, value string) { raw[key] = value })
	for key, value := range sigma.RedactFields(raw) { // never trace secrets in clear text
		fields["event_"+key] = value
	}
	log.WithFields(fields).Debug("Trace event")
}

func (a *Agent) printWelcomeBanner() {
	// Keep JSON log mode machine-friendly by skipping non-JSON banner text.
	if a.params.JSONOutput {
		return
	}

	version := strings.TrimSpace(a.params.Version)
	if version == "" {
		version = DefaultVersion
	}
	if !strings.HasPrefix(strings.ToLower(version), "v") {
		version = "v" + version
	}

	lines := []string{
		"  __    _     ___   ___   ___    __",
		" / /\\  | | | | |_) / / \\ | |_)  / /\\",
		"/_/--\\ \\_\\_/ |_| \\ \\_\\_/ |_| \\ /_/--\\",
		"",
		"Real-Time Sigma Matching on Linux via eBPF",
		"",
		fmt.Sprintf("(c) Florian Roth, 2026, %s", version),
	}

	width := 0
	for _, line := range lines {
		if len(line) > width {
			width = len(line)
		}
	}

	var b strings.Builder
	b.WriteString(strings.Repeat("=", width))
	b.WriteString("\n")
	for _, line := range lines {
		b.WriteString(line)
		b.WriteString(strings.Repeat(" ", width-len(line)))
		b.WriteString("\n")
	}
	b.WriteString(strings.Repeat("=", width))
	b.WriteString("\n")

	_, _ = fmt.Fprintln(log.StandardLogger().Out, b.String())
}

// openSecureLogFile opens a logfile path in append mode while refusing
// symlink targets and non-regular files.
func openSecureLogFile(path string) (*os.File, error) {
	path = filepath.Clean(path)

	fd, err := syscall.Open(
		path,
		syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOFOLLOW,
		0600,
	)
	if err != nil {
		return nil, fmt.Errorf("opening logfile %q: %w", path, err)
	}

	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("opening logfile %q: failed to wrap file descriptor", path)
	}

	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat logfile %q: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("logfile %q must be a regular file", path)
	}

	return f, nil
}

// isCanaryEvent reports whether e was produced by the anti-tamper canary
// helper and must be hidden from detection.
func (a *Agent) isCanaryEvent(e provider.Event) bool {
	g := a.tamper.Load()
	return g != nil && g.canary.Observe(e)
}

// syslogEnabled reports whether the optional syslog input is configured.
func (a *Agent) syslogEnabled() bool {
	return len(a.params.SyslogFiles) > 0 || a.params.SyslogJournal
}

// fieldCatalog returns the predicate that tells the Sigma consumer which
// fields the enabled event sources can emit for a logsource service.
func fieldCatalog(auditMode string, syslog bool) func(service, field string) bool {
	return func(service, field string) bool {
		if isSyslogService(service) {
			return syslog && syslogprovider.KnownFields[field]
		}
		if service != "auditd" {
			return ebpfprovider.IsSysmonStyleField(field)
		}
		switch auditMode {
		case AuditModeAuditd, AuditModeBoth:
			return true // a raw audit log can carry any field
		case AuditModeEBPF:
			return ebpfprovider.IsAuditStyleField(field)
		}
		return false
	}
}

func isSyslogService(s string) bool {
	for _, x := range syslogprovider.AllServices {
		if x == s {
			return true
		}
	}
	return false
}

// logsourceServices lists the Sigma logsource services the enabled inputs feed.
// serviceHint names the flags that collect the given Sigma logsource
// services, for the startup notice about rules that are not active.
func serviceHint(services []string) string {
	var hints []string
	syslogSvc := map[string]bool{}
	for _, s := range syslogprovider.AllServices {
		syslogSvc[s] = true
	}
	for _, s := range services {
		if syslogSvc[s] {
			hints = append(hints, "--syslog-journal or --syslog-log collects the syslog services")
			break
		}
	}
	for _, s := range services {
		if s == "auditd" {
			hints = append(hints, "--audit-mode ebpf collects auditd")
			break
		}
	}
	return strings.Join(hints, "; ")
}

func logsourceServices(auditMode string, syslog bool) []string {
	s := []string{} // non-nil: an empty list must not fall back to the default
	if auditMode != AuditModeOff {
		s = append(s, "auditd")
	}
	if syslog {
		s = append(s, syslogprovider.AllServices...)
	}
	return s
}
