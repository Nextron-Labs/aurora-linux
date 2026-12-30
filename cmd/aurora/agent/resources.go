package agent

import (
	"math"
	"os"
	"path/filepath"
	"runtime/metrics"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/profiling"
	log "github.com/sirupsen/logrus"
)

var processStart = time.Now()

// processUsage returns the resource use of Aurora's process. Reading it
// doesn't stop the Go runtime.
func processUsage() profiling.Process {
	rss, _ := residentBytes("/proc/self/statm")
	cgroup, _ := cgroupMemoryUsage("/proc/self/cgroup", "/sys/fs/cgroup")
	u := profiling.Process{CPUSeconds: cpuSeconds(), RSSBytes: rss, CgroupBytes: cgroup}

	m := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	metrics.Read(m)
	value := func(i int) uint64 {
		if m[i].Value.Kind() != metrics.KindUint64 {
			return 0
		}
		return m[i].Value.Uint64()
	}
	u.HeapBytes = value(0)
	u.GoBytes = value(1) - value(2)
	u.Goroutines = value(3)
	u.GCCycles = value(4)
	return u
}

// cpuSeconds returns the CPU time the process has used, in user and kernel mode.
func cpuSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()).Seconds()
}

// residentBytes returns the resident memory from a /proc/<pid>/statm file.
func residentBytes(statm string) (uint64, bool) {
	data, err := os.ReadFile(statm)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return pages * uint64(os.Getpagesize()), true
}

// cgroupMemoryUsage returns the memory use of the process's cgroup, or of the
// closest ancestor that accounts for memory. The arguments are those of
// cgroupMemoryLimit.
func cgroupMemoryUsage(procCgroup, cgroupRoot string) (uint64, bool) {
	var usage uint64
	found := false
	eachMemoryCgroup(procCgroup, cgroupRoot, func(dir string, v2 bool) {
		if found {
			return
		}
		name := "memory.usage_in_bytes"
		if v2 {
			name = "memory.current"
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64); err == nil {
			usage, found = n, true
		}
	})
	return usage, found
}

// cpuMeter turns the CPU time used so far into a percentage of one core since
// the previous reading.
type cpuMeter struct {
	at   time.Time
	used float64
}

func newCPUMeter() *cpuMeter { return &cpuMeter{at: time.Now(), used: cpuSeconds()} }

func (m *cpuMeter) percent() float64 {
	now, used := time.Now(), cpuSeconds()
	elapsed := now.Sub(m.at).Seconds()
	pct := 0.0
	if elapsed > 0 {
		pct = (used - m.used) / elapsed * 100
	}
	m.at, m.used = now, used
	return math.Round(pct*10) / 10
}

// addResourceStats reports Aurora's own CPU time and memory: cpu_pct is the
// share of one core since the previous statistics line.
func (a *Agent) addResourceStats(fields log.Fields, cpu *cpuMeter) {
	u := processUsage()
	fields["cpu_pct"] = cpu.percent()
	fields["rss_bytes"] = u.RSSBytes
	fields["heap_bytes"] = u.HeapBytes
	fields["bpf_map_bytes"] = a.bpfUsage(false).MapBytes
	if u.CgroupBytes > 0 {
		fields["cgroup_bytes"] = u.CgroupBytes
	}
}
