package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/profiling"
	ebpfprovider "github.com/Nextron-Labs/aurora-linux/lib/provider/ebpf"
	log "github.com/sirupsen/logrus"
)

// PprofSocketOff is the --pprof-socket value that turns the socket off.
const PprofSocketOff = "off"

// pprofSocketPath returns where to create the profiling socket, "" for none.
// Unless --pprof-socket says otherwise, that's the runtime directory systemd
// gives the service. isDefault tells the two apart.
func (a *Agent) pprofSocketPath() (path string, isDefault bool) {
	switch p := strings.TrimSpace(a.params.PprofSocket); p {
	case PprofSocketOff:
		return "", false
	case "":
		// Several runtime directories are separated by colons.
		dir, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":")
		if dir == "" {
			return "", false
		}
		return filepath.Join(dir, profiling.SocketName), true
	default:
		return p, false
	}
}

// startPprofEndpoint serves Go's profiles and Aurora's own figures on the
// profiling socket and, if set, on --pprof-listen.
func (a *Agent) startPprofEndpoint() error {
	var listeners []net.Listener
	fail := func(err error) error {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		return err
	}

	if addr := strings.TrimSpace(a.params.PprofListen); addr != "" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fail(fmt.Errorf("starting pprof endpoint on %q: %w", addr, err))
		}
		a.pprofAddr = ln.Addr().String()
		listeners = append(listeners, ln)
	}
	if path, isDefault := a.pprofSocketPath(); path != "" {
		ln, err := listenPprofSocket(path)
		switch {
		case err == nil:
			listeners = append(listeners, ln)
		case isDefault:
			// Nobody asked for it, so it must not keep Aurora from starting.
			log.WithError(err).Warn("Profiling socket unavailable; aurora-util collect-profile can't connect")
		default:
			a.pprofAddr = ""
			return fail(fmt.Errorf("creating --pprof-socket: %w", err))
		}
	}
	if len(listeners) == 0 {
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.HandleFunc(profiling.StatsPath, a.serveStats)

	// Ends running requests at shutdown: a CPU profile takes 30 s, and a
	// stream of figures has no end.
	ctx, cancel := context.WithCancel(context.Background())
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	a.pprofSrv = srv
	a.pprofCancel = cancel
	for _, ln := range listeners {
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.WithError(err).Error("pprof endpoint stopped unexpectedly")
			}
		}()
		log.WithField("address", ln.Addr().String()).Info("Profiling endpoint enabled")
	}
	return nil
}

// listenPprofSocket creates the profiling socket, which only Aurora's own user
// and root can connect to.
func listenPprofSocket(path string) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("%s is in use by another process", path)
		}
		// Left behind by an instance that was killed.
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("removing the previous socket: %w", err)
		}
	}
	// With the umask, there is no moment at which others could connect.
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}

func (a *Agent) stopPprofEndpoint() {
	if a.pprofSrv == nil {
		return
	}

	a.pprofCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := a.pprofSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.WithError(err).Warn("Failed to shut down pprof endpoint cleanly")
	}

	a.pprofSrv = nil
	a.pprofCancel = nil
	a.pprofAddr = ""
}

// serveStats answers with one profiling.Sample or, with ?interval=, one per
// interval until the client disconnects. eBPF run times are measured only
// during the latter, so a client that dies can't leave the measuring on.
func (a *Agent) serveStats(w http.ResponseWriter, r *http.Request) {
	enc := json.NewEncoder(w)
	arg := r.URL.Query().Get("interval")
	if arg == "" {
		w.Header().Set("Content-Type", "application/json")
		_ = enc.Encode(a.sample(false))
		return
	}
	interval, err := time.ParseDuration(arg)
	if err != nil || interval < profiling.MinStatsInterval {
		http.Error(w, fmt.Sprintf("interval must be a duration of at least %s, got %q", profiling.MinStatsInterval, arg), http.StatusBadRequest)
		return
	}

	stop, measureErr := ebpfprovider.MeasureRunTimes()
	if measureErr == nil {
		defer stop()
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	flush := http.NewResponseController(w)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		s := a.sample(measureErr == nil)
		if measureErr != nil {
			s.BPFError = measureErr.Error()
		}
		if enc.Encode(s) != nil || flush.Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
	}
}

// sample returns Aurora's current resource use. While Aurora is still
// starting, it has only the figures of the process.
func (a *Agent) sample(runTimes bool) profiling.Sample {
	s := profiling.Sample{
		Time:          time.Now().UTC(),
		UptimeSeconds: time.Since(processStart).Seconds(),
		Process:       processUsage(),
	}
	if a.alertContext != nil {
		s.AgentRunID = a.alertContext.RunID
	}
	if !a.collecting.Load() {
		return s
	}
	s.Events = profiling.Events{
		EventsProcessed: a.dist.Processed(),
		EventsLost:      a.listener.LostEvents(),
		SigmaMatches:    a.consumer.Matches(),
		IOCMatches:      a.ioc.Matches(),
		CorrelatorSize:  a.correlator.Len(),
		CorrelatorBytes: a.correlator.Bytes(),
	}
	s.BPF = a.bpfUsage(runTimes)
	return s
}

// bpfUsage returns the use of all of Aurora's eBPF maps and programs.
func (a *Agent) bpfUsage(runTimes bool) profiling.BPF {
	var sensor *ebpfprovider.TamperSensor
	if g := a.tamper.Load(); g != nil {
		sensor = g.sensor
	}
	return ebpfprovider.Usage(a.listener, sensor, runTimes)
}
