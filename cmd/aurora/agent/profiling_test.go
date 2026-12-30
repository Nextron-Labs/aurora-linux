package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/profiling"
)

// socketDir returns a temp directory with a path short enough for a socket,
// which t.TempDir() isn't on macOS.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "aurora-pprof-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func socketClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", path)
		},
	}}
}

func TestPprofSocketPath(t *testing.T) {
	for _, tc := range []struct {
		name, param, runtimeDir, want string
		isDefault                     bool
	}{
		{"by hand", "", "", "", false},
		{"service", "", "/run/aurora-linux", "/run/aurora-linux/pprof.sock", true},
		{"several runtime directories", "", "/run/aurora-linux:/run/other", "/run/aurora-linux/pprof.sock", true},
		{"off", "off", "/run/aurora-linux", "", false},
		{"own path", " /run/x.sock ", "/run/aurora-linux", "/run/x.sock", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("RUNTIME_DIRECTORY", tc.runtimeDir)
			got, isDefault := New(Parameters{PprofSocket: tc.param}).pprofSocketPath()
			if got != tc.want || isDefault != tc.isDefault {
				t.Fatalf("pprofSocketPath() = %q, %v; want %q, %v", got, isDefault, tc.want, tc.isDefault)
			}
		})
	}
}

func TestPprofSocketServesProfilesAndFigures(t *testing.T) {
	dir := socketDir(t)
	t.Setenv("RUNTIME_DIRECTORY", dir)
	path := filepath.Join(dir, "pprof.sock")

	// A socket left behind by a killed instance.
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	_ = old.Close()

	a := New(Parameters{})
	if err := a.startPprofEndpoint(); err != nil {
		t.Fatal(err)
	}
	defer a.stopPprofEndpoint()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, want 0600", st.Mode().Perm())
	}

	client := socketClient(path)
	resp, err := client.Get("http://aurora/debug/pprof/heap")
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(profile) < 2 || profile[0] != 0x1f || profile[1] != 0x8b {
		t.Errorf("heap profile: status %s, %d bytes, want a gzip file", resp.Status, len(profile))
	}

	resp, err = client.Get("http://aurora" + profiling.StatsPath)
	if err != nil {
		t.Fatal(err)
	}
	var s profiling.Sample
	err = json.NewDecoder(resp.Body).Decode(&s)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if s.HeapBytes == 0 || s.GoBytes < s.HeapBytes || s.Goroutines == 0 || s.CPUSeconds <= 0 || s.UptimeSeconds <= 0 {
		t.Errorf("figures of the process are missing: %+v", s)
	}
	if runtime.GOOS == "linux" && s.RSSBytes == 0 {
		t.Error("rss_bytes is 0")
	}

	for _, interval := range []string{"0s", "10ms", "-1m", "soon"} {
		resp, err := client.Get("http://aurora" + profiling.StatsPath + "?interval=" + interval)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("interval=%s: status %s, want 400", interval, resp.Status)
		}
	}
}

func TestPprofSocketStopEndsRunningRequests(t *testing.T) {
	dir := socketDir(t)
	path := filepath.Join(dir, "p.sock")
	a := New(Parameters{PprofSocket: path})
	if err := a.startPprofEndpoint(); err != nil {
		t.Fatal(err)
	}
	resp, err := socketClient(path).Get("http://aurora" + profiling.StatsPath + "?interval=1s")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	lines := bufio.NewScanner(resp.Body)
	var samples []profiling.Sample
	for len(samples) < 2 && lines.Scan() {
		var s profiling.Sample
		if err := json.Unmarshal(lines.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		samples = append(samples, s)
	}
	if len(samples) != 2 || samples[1].Time.Sub(samples[0].Time) < 500*time.Millisecond {
		t.Fatalf("want two samples a second apart, got %+v", samples)
	}

	start := time.Now()
	a.stopPprofEndpoint()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("stopping took %s with a client connected", d)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there after stopping: %v", err)
	}
}

func TestPprofSocketRefusesWhatItDidNotCreate(t *testing.T) {
	dir := socketDir(t)

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(Parameters{PprofSocket: file}).startPprofEndpoint(); err == nil {
		t.Error("an existing file was accepted as the socket")
	}
	if data, _ := os.ReadFile(file); string(data) != "keep" {
		t.Error("the existing file was changed")
	}

	// Another instance uses the default path: start without the socket.
	used, err := net.Listen("unix", filepath.Join(dir, profiling.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = used.Close() }()
	t.Setenv("RUNTIME_DIRECTORY", dir)
	a := New(Parameters{})
	if err := a.startPprofEndpoint(); err != nil {
		t.Errorf("the default socket is in use: startPprofEndpoint() = %v, want nil", err)
	}
	if a.pprofSrv != nil {
		t.Error("the endpoint runs without a listener")
	}
	if c, err := net.Dial("unix", used.Addr().String()); err != nil {
		t.Errorf("the other instance's socket is gone: %v", err)
	} else {
		_ = c.Close()
	}
}

func TestValidatePprofSocket(t *testing.T) {
	for value, ok := range map[string]bool{"": true, "off": true, "/run/x.sock": true, "x.sock": false} {
		params := DefaultParameters()
		params.RuleDirs = []string{t.TempDir()}
		params.PprofSocket = value
		err := ValidateParameters(params)
		if (err == nil) != ok {
			t.Errorf("--pprof-socket %q: error = %v, want ok = %v", value, err, ok)
		}
		if err != nil && !strings.Contains(err.Error(), "--pprof-socket") {
			t.Errorf("--pprof-socket %q: error doesn't name the flag: %v", value, err)
		}
	}
}

func TestCgroupMemoryUsage(t *testing.T) {
	dir := t.TempDir()
	write := func(path, content string) string {
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	v2 := write("v2/cgroup", "0::/system.slice/aurora.service\n")
	write("v2/fs/system.slice/memory.current", "900\n")
	write("v2/fs/system.slice/aurora.service/memory.current", "123\n")
	if n, ok := cgroupMemoryUsage(v2, filepath.Join(dir, "v2/fs")); !ok || n != 123 {
		t.Errorf("cgroup v2: %d, %v; want 123", n, ok)
	}
	v1 := write("v1/cgroup", "5:cpu:/a\n4:memory:/aurora\n")
	write("v1/fs/memory/aurora/memory.usage_in_bytes", "456\n")
	if n, ok := cgroupMemoryUsage(v1, filepath.Join(dir, "v1/fs")); !ok || n != 456 {
		t.Errorf("cgroup v1: %d, %v; want 456", n, ok)
	}
	if _, ok := cgroupMemoryUsage(filepath.Join(dir, "missing"), dir); ok {
		t.Error("no cgroup file: want not ok")
	}
}

func TestCPUMeter(t *testing.T) {
	m := newCPUMeter()
	for start := time.Now(); time.Since(start) < 200*time.Millisecond; {
	}
	if pct := m.percent(); pct < 20 {
		t.Errorf("busy for 200 ms: cpu_pct = %v, want more than 20", pct)
	}
	time.Sleep(200 * time.Millisecond)
	if pct := m.percent(); pct < 0 || pct > 100 {
		t.Errorf("idle: cpu_pct = %v", pct)
	}
}

func TestResourceStatsWithoutListener(t *testing.T) {
	a := New(Parameters{})
	if s := a.sample(true); s.EventsProcessed != 0 || s.MapBytes != 0 || s.HeapBytes == 0 {
		t.Errorf("sample while starting = %+v", s)
	}
}
