package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/profiling"
	"github.com/spf13/cobra"
)

const (
	// maxSampleInterval is how often a run with --interval records Aurora's
	// figures, unless --interval is shorter.
	maxSampleInterval = time.Minute
	// reconnectDelay is the pause before connecting to Aurora again, for
	// example while it restarts.
	reconnectDelay = 5 * time.Second
	profileStamp   = "20060102T150405Z"
)

type profileCaptureOptions struct {
	PprofURL   string
	OutputDir  string
	CPUSeconds int
	Heap       bool
	Allocs     bool
	Timeout    time.Duration
	Interval   time.Duration
	Duration   time.Duration
}

func collectProfileCommand() *cobra.Command {
	var opts profileCaptureOptions
	cmd := &cobra.Command{
		Use:   "collect-profile",
		Short: "Collect CPU and memory profiles from the running Aurora agent",
		Long: `Collect CPU and memory profiles from the running Aurora agent, for "go tool pprof".

With --interval, it collects a set of profiles per interval, for --duration or
until interrupted, and records Aurora's CPU time, memory, event counts and eBPF
use in two CSV files:

  aurora-stats-<time>.csv  one row a minute (or per interval, if shorter)
  aurora-ebpf-<time>.csv   one row per eBPF program and interval

It needs root to connect to the service's profiling socket.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runCollectProfile(ctx, opts)
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.PprofURL, "pprof-url", "unix://"+profiling.ServiceSocket, "Aurora's profiling endpoint: unix://<socket> or http://<host:port>")
	f.StringVar(&opts.OutputDir, "output-dir", ".", "Directory where profiles are written")
	f.IntVar(&opts.CPUSeconds, "cpu-seconds", 30, "CPU profile duration in seconds (0 disables CPU profile)")
	f.BoolVar(&opts.Heap, "heap", true, "Collect heap profile (memory in use)")
	f.BoolVar(&opts.Allocs, "allocs", false, "Collect allocs profile (all allocations since the start)")
	f.DurationVar(&opts.Timeout, "timeout", 0, "HTTP timeout per profile (default: derived from cpu-seconds)")
	f.DurationVar(&opts.Interval, "interval", 0, "Collect a set of profiles per interval, plus figures over time as CSV (example: 10m)")
	f.DurationVar(&opts.Duration, "duration", 0, "With --interval: stop after this time (example: 24h; default: run until interrupted)")
	return cmd
}

func (o profileCaptureOptions) validate() error {
	switch {
	case o.CPUSeconds < 0:
		return fmt.Errorf("--cpu-seconds must be >= 0, got %d", o.CPUSeconds)
	case o.Interval == 0 && !o.Heap && !o.Allocs && o.CPUSeconds == 0:
		return errors.New("nothing to collect: enable --heap/--allocs or set --cpu-seconds > 0")
	case strings.TrimSpace(o.OutputDir) == "":
		return errors.New("--output-dir cannot be empty")
	case o.Interval < 0 || o.Duration < 0:
		return errors.New("--interval and --duration can't be negative")
	case o.Interval == 0 && o.Duration > 0:
		return errors.New("--duration needs --interval")
	case o.Interval > 0 && o.Interval < profiling.MinStatsInterval:
		return fmt.Errorf("--interval must be at least %s, got %s", profiling.MinStatsInterval, o.Interval)
	case o.Interval > 0 && o.Interval <= time.Duration(o.CPUSeconds)*time.Second:
		return fmt.Errorf("--interval (%s) must be longer than the CPU profile (--cpu-seconds %d)", o.Interval, o.CPUSeconds)
	case o.Duration > 0 && o.Duration <= time.Duration(o.CPUSeconds)*time.Second:
		return fmt.Errorf("--duration (%s) must be longer than the CPU profile (--cpu-seconds %d)", o.Duration, o.CPUSeconds)
	}
	return nil
}

func runCollectProfile(ctx context.Context, opts profileCaptureOptions) error {
	if err := opts.validate(); err != nil {
		return err
	}
	ep, err := newProfileEndpoint(opts.PprofURL)
	if err != nil {
		return err
	}
	opts.OutputDir = strings.TrimSpace(opts.OutputDir)
	if err := os.MkdirAll(opts.OutputDir, 0o755); err != nil {
		return fmt.Errorf("creating output directory %q: %w", opts.OutputDir, err)
	}
	if opts.Interval > 0 {
		return collectOverTime(ctx, ep, opts)
	}
	return collectProfiles(ctx, ep, opts)
}

// profileEndpoint is where Aurora serves its profiles.
type profileEndpoint struct {
	name      string // as given, for messages
	base      string
	transport http.RoundTripper
}

func newProfileEndpoint(raw string) (*profileEndpoint, error) {
	raw = strings.TrimSpace(raw)
	if socket, ok := strings.CutPrefix(raw, "unix:"); ok {
		socket = strings.TrimPrefix(socket, "//")
		if !filepath.IsAbs(socket) {
			return nil, fmt.Errorf("--pprof-url needs the absolute path of the socket, for example unix://%s (got %q)", profiling.ServiceSocket, raw)
		}
		return &profileEndpoint{
			name: socket,
			base: "http://aurora",
			transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, "unix", socket)
				},
			},
		}, nil
	}
	base, err := normalizePprofBaseURL(raw)
	if err != nil {
		return nil, err
	}
	return &profileEndpoint{name: base, base: base, transport: http.DefaultTransport}, nil
}

func normalizePprofBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("--pprof-url cannot be empty")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid --pprof-url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("--pprof-url must use unix, http or https (got %q)", raw)
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("--pprof-url must include host:port (got %q)", raw)
	}

	cleanPath := strings.TrimSuffix(u.Path, "/")
	cleanPath = strings.TrimSuffix(cleanPath, "/debug/pprof")
	if cleanPath == "/debug/pprof" {
		cleanPath = ""
	}
	u.Path = cleanPath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""

	return strings.TrimSuffix(u.String(), "/"), nil
}

// connectError adds what usually is the reason that Aurora can't be reached.
func (ep *profileEndpoint) connectError(err error) error {
	hint := "is Aurora running?"
	if errors.Is(err, os.ErrPermission) {
		hint = "run this as root"
	}
	return fmt.Errorf("can't connect to Aurora's profiling endpoint at %s (%s): %w", ep.name, hint, err)
}

// collectProfiles writes one set of profiles.
func collectProfiles(ctx context.Context, ep *profileEndpoint, opts profileCaptureOptions) error {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
		if opts.CPUSeconds > 0 {
			timeout = time.Duration(opts.CPUSeconds+15) * time.Second
		}
	}
	client := &http.Client{Timeout: timeout, Transport: ep.transport}
	ts := time.Now().UTC().Format(profileStamp)

	save := func(endpoint, name string) error {
		path := filepath.Join(opts.OutputDir, name)
		if err := downloadFile(ctx, client, ep.base+"/debug/pprof/"+endpoint, "", path); err != nil {
			_ = os.Remove(path) // no truncated profiles
			var op *net.OpError
			if errors.As(err, &op) && op.Op == "dial" {
				return ep.connectError(op)
			}
			return err
		}
		fmt.Printf("Wrote profile: %s\n", path)
		return nil
	}
	if opts.CPUSeconds > 0 {
		if err := save(fmt.Sprintf("profile?seconds=%d", opts.CPUSeconds), fmt.Sprintf("aurora-cpu-%ds-%s.pprof", opts.CPUSeconds, ts)); err != nil {
			return err
		}
	}
	if opts.Heap {
		if err := save("heap?gc=1", fmt.Sprintf("aurora-heap-%s.pprof", ts)); err != nil {
			return err
		}
	}
	if opts.Allocs {
		if err := save("allocs?gc=1", fmt.Sprintf("aurora-allocs-%s.pprof", ts)); err != nil {
			return err
		}
	}
	return nil
}

// collectOverTime writes a set of profiles per interval and records Aurora's
// figures until the duration is over or ctx ends. Aurora may restart
// meanwhile: what fails in between is reported and left out.
func collectOverTime(ctx context.Context, ep *profileEndpoint, opts profileCaptureOptions) error {
	if opts.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Duration)
		defer cancel()
	}
	every := min(opts.Interval, maxSampleInterval)
	stream, err := ep.openStats(ctx, every)
	if err != nil {
		return err
	}
	rec, err := newStatsRecorder(opts.OutputDir, opts.Interval)
	if err != nil {
		_ = stream.Close()
		return err
	}
	fmt.Printf("Recording Aurora's figures in %s and %s\n", rec.stats.path, rec.programs.path)
	recorded := make(chan error, 1)
	go func() { recorded <- rec.run(ctx, ep, stream, every) }()

	sets, failed := 0, 0
	if opts.CPUSeconds > 0 || opts.Heap || opts.Allocs {
		ticker := time.NewTicker(opts.Interval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			err := collectProfiles(ctx, ep, opts)
			switch {
			case err == nil:
				sets++
			case ctx.Err() == nil:
				failed++
				fmt.Fprintf(os.Stderr, "Skipped a set of profiles: %v\n", err)
			}
			select {
			case <-ctx.Done():
			case <-ticker.C:
			}
		}
	}

	err = <-recorded
	fmt.Printf("Collected %d set(s) of profiles and %d row(s) of figures in %s\n", sets, rec.rows, opts.OutputDir)
	if failed > 0 {
		fmt.Printf("%d set(s) of profiles are missing or incomplete, see the messages above\n", failed)
	}
	return err
}

// openStats starts a stream of samples, one per interval.
func (ep *profileEndpoint) openStats(ctx context.Context, every time.Duration) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.base+profiling.StatsPath+"?interval="+every.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: ep.transport}).Do(req)
	if err != nil {
		return nil, ep.connectError(err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s answered %s to a request for Aurora's figures (they need the same Aurora version as aurora-util, or a newer one)", ep.name, resp.Status)
	}
	return resp.Body, nil
}

// statsRecorder writes samples to the two CSV files.
type statsRecorder struct {
	stats    *csvFile
	programs *csvFile
	interval time.Duration // of the rows in programs

	rows     int
	last     *profiling.Sample // previous row in stats
	lastProg *profiling.Sample // where the current interval of programs began
	bpfError string            // reported last
}

func newStatsRecorder(dir string, interval time.Duration) (*statsRecorder, error) {
	ts := time.Now().UTC().Format(profileStamp)
	stats, err := createCSV(filepath.Join(dir, "aurora-stats-"+ts+".csv"),
		"time", "uptime_seconds", "cpu_pct", "rss_bytes", "cgroup_bytes", "heap_bytes", "go_bytes", "goroutines", "gc_cycles",
		"events_processed", "events_lost", "sigma_matches", "ioc_matches", "correlator_size", "correlator_bytes",
		"bpf_map_bytes", "bpf_cpu_pct")
	if err != nil {
		return nil, err
	}
	programs, err := createCSV(filepath.Join(dir, "aurora-ebpf-"+ts+".csv"),
		"time", "seconds", "program", "runs", "cpu_ms", "avg_ns", "cpu_pct")
	if err != nil {
		_ = stats.Close()
		return nil, err
	}
	return &statsRecorder{stats: stats, programs: programs, interval: interval}, nil
}

// run records the stream until ctx ends, and connects again whenever Aurora
// goes away. It fails only if a file can't be written.
func (r *statsRecorder) run(ctx context.Context, ep *profileEndpoint, stream io.ReadCloser, every time.Duration) (err error) {
	defer func() {
		err = errors.Join(err, r.addPrograms(r.last), r.stats.Close(), r.programs.Close())
	}()
	for {
		dec := json.NewDecoder(bufio.NewReader(stream))
		for {
			var s profiling.Sample
			if dec.Decode(&s) != nil {
				break
			}
			if err := r.add(&s); err != nil {
				_ = stream.Close()
				return err
			}
		}
		_ = stream.Close()
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "Lost the connection to Aurora; trying again every %s\n", reconnectDelay)
		}
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(reconnectDelay):
			}
			if stream, err = ep.openStats(ctx, every); err == nil {
				fmt.Fprintln(os.Stderr, "Connected to Aurora again")
				break
			}
		}
	}
}

// add writes the row of one sample.
func (r *statsRecorder) add(s *profiling.Sample) error {
	if s.BPFError != "" && s.BPFError != r.bpfError {
		fmt.Fprintf(os.Stderr, "No CPU time of the eBPF programs: %s\n", s.BPFError)
	}
	r.bpfError = s.BPFError

	cpu, bpfCPU := "", ""
	if seconds, ok := since(r.last, s); ok {
		cpu = decimal((s.CPUSeconds - r.last.CPUSeconds) / seconds * 100)
		if len(s.Programs) > 0 && len(r.last.Programs) > 0 {
			var ns uint64
			for _, p := range programDeltas(r.last, s) {
				ns += p.RunNanoseconds
			}
			bpfCPU = decimal(float64(ns) / 1e9 / seconds * 100)
		}
	} else if err := r.addPrograms(r.last); err != nil { // Aurora restarted
		return err
	}
	u := strconv.FormatUint
	err := r.stats.Write(
		s.Time.UTC().Format(time.RFC3339), strconv.FormatFloat(s.UptimeSeconds, 'f', 0, 64), cpu,
		u(s.RSSBytes, 10), u(s.CgroupBytes, 10), u(s.HeapBytes, 10), u(s.GoBytes, 10), u(s.Goroutines, 10), u(s.GCCycles, 10),
		u(s.EventsProcessed, 10), u(s.EventsLost, 10), u(s.SigmaMatches, 10), u(s.IOCMatches, 10),
		strconv.Itoa(s.CorrelatorSize), strconv.FormatInt(s.CorrelatorBytes, 10),
		u(s.MapBytes, 10), bpfCPU)
	if err != nil {
		return err
	}
	r.rows++
	r.last = s
	if _, ok := since(r.lastProg, s); !ok {
		r.lastProg = s
		return nil
	}
	// Half a sample of tolerance: the ticks of both sides aren't aligned.
	if s.Time.Sub(r.lastProg.Time) >= r.interval-min(r.interval, maxSampleInterval)/2 {
		return r.addPrograms(s)
	}
	return nil
}

// addPrograms writes what each eBPF program did since the last call and starts
// a new interval at s.
func (r *statsRecorder) addPrograms(s *profiling.Sample) error {
	seconds, ok := since(r.lastProg, s)
	if !ok {
		return nil
	}
	for _, p := range programDeltas(r.lastProg, s) {
		if p.Runs == 0 {
			continue
		}
		ns := float64(p.RunNanoseconds)
		err := r.programs.Write(
			s.Time.UTC().Format(time.RFC3339), strconv.FormatFloat(seconds, 'f', 0, 64), p.Name,
			strconv.FormatUint(p.Runs, 10), decimal(ns/1e6), strconv.FormatFloat(ns/float64(p.Runs), 'f', 0, 64),
			decimal(ns/1e9/seconds*100))
		if err != nil {
			return err
		}
	}
	r.lastProg = s
	return nil
}

// since returns the seconds between two samples. It isn't ok if there is
// nothing to compare: no earlier sample, or Aurora restarted in between.
func since(from, to *profiling.Sample) (seconds float64, ok bool) {
	if from == nil || to == nil || from.AgentRunID != to.AgentRunID {
		return 0, false
	}
	seconds = to.Time.Sub(from.Time).Seconds()
	return seconds, seconds > 0
}

// programDeltas returns the runs and run times of each program between two
// samples of the same Aurora process.
func programDeltas(from, to *profiling.Sample) []profiling.BPFProgram {
	before := make(map[string]profiling.BPFProgram, len(from.Programs))
	for _, p := range from.Programs {
		before[p.Name] = p
	}
	out := make([]profiling.BPFProgram, 0, len(to.Programs))
	for _, p := range to.Programs {
		b := before[p.Name]
		if p.Runs < b.Runs || p.RunNanoseconds < b.RunNanoseconds {
			continue
		}
		p.Runs -= b.Runs
		p.RunNanoseconds -= b.RunNanoseconds
		out = append(out, p)
	}
	return out
}

func decimal(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }

// csvFile writes each row through to disk, so an interrupted run loses nothing.
type csvFile struct {
	path string
	f    *os.File
	w    *csv.Writer
}

func createCSV(path string, header ...string) (*csvFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", path, err)
	}
	c := &csvFile{path: path, f: f, w: csv.NewWriter(f)}
	if err := c.Write(header...); err != nil {
		_ = f.Close()
		return nil, err
	}
	return c, nil
}

func (c *csvFile) Write(row ...string) error {
	if err := c.w.Write(row); err != nil {
		return fmt.Errorf("writing %s: %w", c.path, err)
	}
	c.w.Flush()
	if err := c.w.Error(); err != nil {
		return fmt.Errorf("writing %s: %w", c.path, err)
	}
	return nil
}

func (c *csvFile) Close() error { return c.f.Close() }
