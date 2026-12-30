package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/profiling"
)

func TestProfileOptions(t *testing.T) {
	ok := profileCaptureOptions{OutputDir: ".", CPUSeconds: 30, Heap: true}
	for name, tc := range map[string]struct {
		change func(*profileCaptureOptions)
		want   string
	}{
		"once":                    {func(o *profileCaptureOptions) {}, ""},
		"over time":               {func(o *profileCaptureOptions) { o.Interval, o.Duration = 10*time.Minute, 24*time.Hour }, ""},
		"figures only":            {func(o *profileCaptureOptions) { o.Interval, o.CPUSeconds, o.Heap = time.Minute, 0, false }, ""},
		"nothing":                 {func(o *profileCaptureOptions) { o.CPUSeconds, o.Heap = 0, false }, "nothing to collect"},
		"duration alone":          {func(o *profileCaptureOptions) { o.Duration = time.Hour }, "--duration needs --interval"},
		"interval below profile":  {func(o *profileCaptureOptions) { o.Interval = 30 * time.Second }, "must be longer than the CPU profile"},
		"duration below profile":  {func(o *profileCaptureOptions) { o.Interval, o.Duration = time.Minute, 20*time.Second }, "--duration (20s) must be longer"},
		"interval below a second": {func(o *profileCaptureOptions) { o.Interval, o.CPUSeconds = time.Millisecond, 0 }, "at least 1s"},
		"negative":                {func(o *profileCaptureOptions) { o.Interval = -time.Minute }, "can't be negative"},
	} {
		o := ok
		tc.change(&o)
		err := o.validate()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: error = %v, want %q", name, err, tc.want)
		}
	}
}

func TestCollectProfileConnectErrors(t *testing.T) {
	for url, want := range map[string]string{
		"unix:///nonexistent/pprof.sock": "can't connect to Aurora's profiling endpoint at /nonexistent/pprof.sock (is Aurora running?)",
		"unix://pprof.sock":              "absolute path",
		"ftp://127.0.0.1":                "must use unix, http or https",
	} {
		for _, interval := range []time.Duration{0, time.Second} {
			dir := t.TempDir()
			err := runCollectProfile(context.Background(), profileCaptureOptions{PprofURL: url, OutputDir: dir, Heap: true, Interval: interval})
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s, interval %s: error = %v, want %q", url, interval, err, want)
			}
			if files, _ := os.ReadDir(dir); len(files) != 0 {
				t.Errorf("%s, interval %s: left %d files behind", url, interval, len(files))
			}
		}
	}
}

func readCSV(t *testing.T, pattern string) []map[string]string {
	t.Helper()
	files, _ := filepath.Glob(pattern)
	if len(files) != 1 {
		t.Fatalf("%s: %d files, want 1", pattern, len(files))
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]string
	for _, row := range rows[1:] {
		m := map[string]string{}
		for i, name := range rows[0] {
			m[name] = row[i]
		}
		out = append(out, m)
	}
	return out
}

// Runs against a stand-in for Aurora on a Unix socket.
func TestCollectProfileOverTime(t *testing.T) {
	sockets, err := os.MkdirTemp("/tmp", "aurora-util-") // t.TempDir() is too long for a socket on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockets) }()
	socket := filepath.Join(sockets, "pprof.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var heaps atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/heap", func(w http.ResponseWriter, _ *http.Request) {
		if heaps.Add(1) == 2 {
			http.Error(w, "busy", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("heap"))
	})
	mux.HandleFunc(profiling.StatsPath, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("interval"); got != "1s" {
			t.Errorf("asked for interval %q, want 1s", got)
		}
		start := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		for i, s := range []profiling.Sample{
			{AgentRunID: "R-1", Process: profiling.Process{CPUSeconds: 10, RSSBytes: 1000},
				BPF: profiling.BPF{Programs: []profiling.BPFProgram{{Name: "a", Runs: 100, RunNanoseconds: 5_000_000}, {Name: "b", Runs: 7, RunNanoseconds: 7000}}}},
			{AgentRunID: "R-1", Process: profiling.Process{CPUSeconds: 10.25, RSSBytes: 2000}, Events: profiling.Events{EventsLost: 3},
				BPF: profiling.BPF{Programs: []profiling.BPFProgram{{Name: "a", Runs: 300, RunNanoseconds: 25_000_000}, {Name: "b", Runs: 7, RunNanoseconds: 7000}}}},
			// Aurora restarted: its counters start again.
			{AgentRunID: "R-2", Process: profiling.Process{CPUSeconds: 1},
				BPF: profiling.BPF{Programs: []profiling.BPFProgram{{Name: "a", Runs: 1, RunNanoseconds: 1000}}}},
			{AgentRunID: "R-2", Process: profiling.Process{CPUSeconds: 1.5},
				BPF: profiling.BPF{Programs: []profiling.BPFProgram{{Name: "a", Runs: 2, RunNanoseconds: 3000}}}},
		} {
			s.Time = start.Add(time.Duration(i) * time.Second)
			_ = json.NewEncoder(w).Encode(s)
		}
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux}}
	srv.Start()
	defer srv.Close()

	dir := t.TempDir()
	err = runCollectProfile(context.Background(), profileCaptureOptions{
		PprofURL: "unix://" + socket, OutputDir: dir, Heap: true, Interval: time.Second, Duration: 2500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Three requests, of which the second failed.
	if files, _ := filepath.Glob(filepath.Join(dir, "aurora-heap-*.pprof")); len(files) != 2 {
		t.Errorf("%d heap profiles, want 2", len(files))
	}

	stats := readCSV(t, filepath.Join(dir, "aurora-stats-*.csv"))
	if len(stats) != 4 {
		t.Fatalf("%d rows of figures, want 4: %v", len(stats), stats)
	}
	for i, want := range []map[string]string{
		{"time": "2026-12-30T12:00:00Z", "cpu_pct": "", "bpf_cpu_pct": "", "rss_bytes": "1000"},
		{"time": "2026-12-30T12:00:01Z", "cpu_pct": "25.000", "bpf_cpu_pct": "2.000", "rss_bytes": "2000", "events_lost": "3"},
		{"time": "2026-12-30T12:00:02Z", "cpu_pct": "", "bpf_cpu_pct": ""},
		{"time": "2026-12-30T12:00:03Z", "cpu_pct": "50.000", "bpf_cpu_pct": "0.000"},
	} {
		for k, v := range want {
			if stats[i][k] != v {
				t.Errorf("row %d: %s = %q, want %q", i, k, stats[i][k], v)
			}
		}
	}

	programs := readCSV(t, filepath.Join(dir, "aurora-ebpf-*.csv"))
	if len(programs) != 2 {
		t.Fatalf("%d rows of programs, want 2 (b didn't run): %v", len(programs), programs)
	}
	for k, v := range map[string]string{"program": "a", "seconds": "1", "runs": "200", "cpu_ms": "20.000", "avg_ns": "100000", "cpu_pct": "2.000"} {
		if programs[0][k] != v {
			t.Errorf("program a: %s = %q, want %q", k, programs[0][k], v)
		}
	}
	if programs[1]["runs"] != "1" {
		t.Errorf("after the restart: runs = %q, want 1", programs[1]["runs"])
	}
}
