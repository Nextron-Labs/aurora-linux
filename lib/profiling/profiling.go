// Package profiling defines what Aurora reports about its own resource use on
// its profiling endpoint. The agent serves it, aurora-util collects it.
package profiling

import "time"

const (
	// SocketName is the profiling socket's file name in the service's runtime
	// directory.
	SocketName = "pprof.sock"
	// ServiceSocket is where the systemd service has it.
	ServiceSocket = "/run/aurora-linux/" + SocketName
	// StatsPath returns one Sample as JSON or, with ?interval=<duration>, one
	// per interval and line for as long as the client stays connected.
	StatsPath = "/debug/aurora/stats"
	// MinStatsInterval is the shortest interval StatsPath accepts.
	MinStatsInterval = time.Second
)

// Sample is Aurora's resource use at one point in time. Counters run since
// Aurora started; they start again at 0 when AgentRunID changes.
type Sample struct {
	Time          time.Time `json:"time"`
	AgentRunID    string    `json:"agent_run_id"`
	UptimeSeconds float64   `json:"uptime_seconds"`

	Process
	Events
	BPF
}

// Process is the use of Aurora's own process. Values the platform doesn't
// provide are 0.
type Process struct {
	// CPUSeconds is the CPU time used so far, in user and kernel mode.
	CPUSeconds float64 `json:"cpu_seconds"`
	// RSSBytes is the memory resident in RAM.
	RSSBytes uint64 `json:"rss_bytes"`
	// CgroupBytes is the memory of Aurora's control group, which the service's
	// MemoryMax= limits: the process, its eBPF maps and cached file contents.
	CgroupBytes uint64 `json:"cgroup_bytes"`
	// HeapBytes is what Go's heap objects occupy, GoBytes all memory the Go
	// runtime holds.
	HeapBytes  uint64 `json:"heap_bytes"`
	GoBytes    uint64 `json:"go_bytes"`
	Goroutines uint64 `json:"goroutines"`
	GCCycles   uint64 `json:"gc_cycles"`
}

// Events are the counters of Aurora's event processing.
type Events struct {
	EventsProcessed uint64 `json:"events_processed"`
	EventsLost      uint64 `json:"events_lost"`
	SigmaMatches    uint64 `json:"sigma_matches"`
	IOCMatches      uint64 `json:"ioc_matches"`
	CorrelatorSize  int    `json:"correlator_size"`
	CorrelatorBytes int64  `json:"correlator_bytes"`
}

// BPF is the use of Aurora's eBPF maps and programs. The programs run in the
// kernel on behalf of other processes, so their CPU time isn't part of
// Process.CPUSeconds.
type BPF struct {
	MapBytes uint64 `json:"bpf_map_bytes"`
	// Programs is only set while the kernel measures run times, which it does
	// during a request with an interval.
	Programs []BPFProgram `json:"bpf_programs,omitempty"`
	// BPFError says why run times can't be measured.
	BPFError string `json:"bpf_error,omitempty"`
}

// BPFProgram is how often one eBPF program ran and for how long, counted only
// while run times are measured.
type BPFProgram struct {
	Name           string `json:"name"`
	Runs           uint64 `json:"runs"`
	RunNanoseconds uint64 `json:"run_ns"`
}
