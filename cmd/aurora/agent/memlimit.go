package agent

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
)

// goMemLimitPercent is the share of the cgroup memory limit given to the Go
// runtime as a soft limit. The rest is for memory the cgroup charges but Go
// does not see: BPF maps and ring buffers, socket buffers, page cache.
const goMemLimitPercent = 80

// applyGoMemoryLimit sets a soft Go memory limit below the memory limit of
// Aurora's cgroup (systemd's MemoryMax= or MemoryHigh=), so the garbage
// collector runs harder as the heap approaches it instead of leaving the
// kernel to OOM-kill the daemon over garbage it has not collected yet. A
// GOMEMLIMIT environment variable takes precedence. Without a cgroup limit
// nothing is set. It returns the limit it set, or 0.
func applyGoMemoryLimit(procCgroup, cgroupRoot string) int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	limit, ok := cgroupMemoryLimit(procCgroup, cgroupRoot)
	if !ok {
		return 0
	}
	soft := limit / 100 * goMemLimitPercent
	debug.SetMemoryLimit(soft)
	log.WithFields(log.Fields{
		"cgroup_limit_mb": limit >> 20,
		"go_limit_mb":     soft >> 20,
	}).Info("Go memory limit set below the cgroup memory limit")
	return soft
}

// cgroupMemoryLimit returns the lowest memory limit (cgroup v2 memory.max or
// memory.high, cgroup v1 memory.limit_in_bytes) set on the process's cgroup
// or any of its ancestors. procCgroup is /proc/self/cgroup, cgroupRoot the
// cgroup mount (/sys/fs/cgroup).
func cgroupMemoryLimit(procCgroup, cgroupRoot string) (int64, bool) {
	var limit int64
	found := false
	consider := func(v int64, ok bool) {
		if ok && (!found || v < limit) {
			limit, found = v, true
		}
	}
	eachMemoryCgroup(procCgroup, cgroupRoot, func(dir string, v2 bool) {
		if !v2 {
			consider(readCgroupLimit(filepath.Join(dir, "memory.limit_in_bytes")))
			return
		}
		consider(readCgroupLimit(filepath.Join(dir, "memory.max")))
		consider(readCgroupLimit(filepath.Join(dir, "memory.high")))
	})
	return limit, found
}

// eachMemoryCgroup calls fn for the directory of each cgroup that accounts for
// the process's memory (v2, or v1's memory controller), then for its ancestors.
func eachMemoryCgroup(procCgroup, cgroupRoot string, fn func(dir string, v2 bool)) {
	data, err := os.ReadFile(procCgroup)
	if err != nil {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		// hierarchy-ID:controller-list:cgroup-path
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) != 3 {
			continue
		}
		switch {
		case parts[0] == "0" && parts[1] == "":
			walkCgroup(cgroupRoot, parts[2], func(dir string) { fn(dir, true) })
		case hasController(parts[1], "memory"):
			walkCgroup(filepath.Join(cgroupRoot, "memory"), parts[2], func(dir string) { fn(dir, false) })
		}
	}
}

func hasController(list, name string) bool {
	for _, c := range strings.Split(list, ",") {
		if c == name {
			return true
		}
	}
	return false
}

// walkCgroup calls fn for the cgroup directory of path under root and each
// ancestor up to root. A path leading outside root (a cgroup namespace shows
// ancestors as "/..") starts at root.
func walkCgroup(root, path string, fn func(dir string)) {
	root = filepath.Clean(root)
	dir := filepath.Join(root, path)
	if dir != root && !strings.HasPrefix(dir, root+string(filepath.Separator)) {
		dir = root
	}
	for {
		fn(dir)
		if dir == root {
			return
		}
		dir = filepath.Dir(dir)
	}
}

// readCgroupLimit parses a memory limit file. "max" and cgroup v1's
// page-aligned maximum mean no limit.
func readCgroupLimit(path string) (int64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || v <= 0 || v >= 1<<62 {
		return 0, false
	}
	return v, true
}
