package agent

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

// fakeCgroup writes /proc/self/cgroup content and cgroup files (path relative
// to the cgroup root -> content) and returns both paths.
func fakeCgroup(t *testing.T, procCgroup string, files map[string]string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "cgroup")
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc := filepath.Join(dir, "self-cgroup")
	if err := os.WriteFile(proc, []byte(procCgroup), 0o644); err != nil {
		t.Fatal(err)
	}
	return proc, root
}

func TestCgroupMemoryLimit(t *testing.T) {
	const svc = "system.slice/aurora.service/"
	for _, tc := range []struct {
		name  string
		proc  string
		files map[string]string
		want  int64 // 0 = no limit
	}{
		{
			name: "v2 service MemoryMax",
			proc: "0::/system.slice/aurora.service\n",
			files: map[string]string{
				svc + "memory.max": "536870912", svc + "memory.high": "max",
				"system.slice/memory.max": "max",
			},
			want: 512 << 20,
		},
		{
			name: "v2 lower limit on an ancestor",
			proc: "0::/system.slice/aurora.service\n",
			files: map[string]string{
				svc + "memory.max": "536870912", "system.slice/memory.max": "268435456",
			},
			want: 256 << 20,
		},
		{
			name:  "v2 MemoryHigh below MemoryMax",
			proc:  "0::/system.slice/aurora.service\n",
			files: map[string]string{svc + "memory.max": "536870912", svc + "memory.high": "402653184"},
			want:  384 << 20,
		},
		{
			name:  "v2 unlimited",
			proc:  "0::/system.slice/aurora.service\n",
			files: map[string]string{svc + "memory.max": "max", svc + "memory.high": "max"},
		},
		{
			name: "v1 memory controller",
			proc: "12:pids:/system.slice/aurora.service\n4:memory:/system.slice/aurora.service\n0::/system.slice/aurora.service\n",
			files: map[string]string{
				"memory/" + svc + "memory.limit_in_bytes": "536870912",
				"memory/memory.limit_in_bytes":            "9223372036854771712",
			},
			want: 512 << 20,
		},
		{
			name:  "v1 unlimited",
			proc:  "4:cpu,memory:/user.slice\n",
			files: map[string]string{"memory/user.slice/memory.limit_in_bytes": "9223372036854771712"},
		},
		{
			name:  "cgroup namespace shows ancestors as ..",
			proc:  "0::/../../system.slice/x.service\n",
			files: map[string]string{"memory.max": "1073741824"},
			want:  1 << 30,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proc, root := fakeCgroup(t, tc.proc, tc.files)
			got, ok := cgroupMemoryLimit(proc, root)
			if ok != (tc.want != 0) || got != tc.want {
				t.Fatalf("cgroupMemoryLimit = %d, %v; want %d", got, ok, tc.want)
			}
		})
	}
	if _, ok := cgroupMemoryLimit(filepath.Join(t.TempDir(), "missing"), t.TempDir()); ok {
		t.Error("limit found without /proc/self/cgroup")
	}
}

func TestApplyGoMemoryLimit(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(old) })

	proc, root := fakeCgroup(t, "0::/system.slice/aurora.service\n",
		map[string]string{"system.slice/aurora.service/memory.max": "536870912"})

	t.Setenv("GOMEMLIMIT", "")
	want := int64(536870912) / 100 * goMemLimitPercent
	if got := applyGoMemoryLimit(proc, root); got != want {
		t.Fatalf("applyGoMemoryLimit = %d, want %d", got, want)
	}
	if cur := debug.SetMemoryLimit(-1); cur != want {
		t.Fatalf("runtime memory limit = %d, want %d", cur, want)
	}

	// An operator's GOMEMLIMIT wins.
	debug.SetMemoryLimit(old)
	t.Setenv("GOMEMLIMIT", "300MiB")
	if got := applyGoMemoryLimit(proc, root); got != 0 {
		t.Fatalf("applyGoMemoryLimit overrode GOMEMLIMIT: %d", got)
	}
	if cur := debug.SetMemoryLimit(-1); cur != old {
		t.Fatalf("runtime memory limit changed to %d despite GOMEMLIMIT", cur)
	}
}
