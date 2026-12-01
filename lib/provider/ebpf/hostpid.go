package ebpf

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// DiscoverHostPID returns Aurora's tgid in the root pid namespace, which is
// what BPF programs see. It equals os.Getpid() unless Aurora runs inside a
// pid namespace. On failure it falls back to os.Getpid().
func DiscoverHostPID() (uint32, error) {
	self, _, err := DiscoverHostPIDs()
	return self, err
}

// DiscoverHostPIDs returns Aurora's tgid and its parent's tgid in the root pid
// namespace. When Aurora runs as a service the parent is the service manager,
// which is not pid 1 there if the service manager runs in a container. On
// failure self falls back to os.Getpid() and parent is 0.
func DiscoverHostPIDs() (self, parent uint32, err error) {
	self = uint32(os.Getpid())
	spec, err := loadWhoami()
	if err != nil {
		return self, 0, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return self, 0, err
	}
	defer coll.Close()

	lnk, err := link.Tracepoint("syscalls", "sys_enter_getpgid", coll.Programs["whoami_getpgid"], nil)
	if err != nil {
		return self, 0, err
	}
	defer lnk.Close()

	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return self, 0, err
	}
	// A positive pid that cannot exist (> PID_MAX_LIMIT 4194304): getpgid fails
	// with ESRCH and has no side effects.
	magic := uint64(binary.LittleEndian.Uint32(b[:])&0x3FFFFFFF) | 0x40000000
	m := coll.Maps["whoami"]
	if err := m.Put(uint32(0), magic); err != nil {
		return self, 0, err
	}
	_, _ = syscall.Getpgid(int(magic))

	var host, hostParent uint64
	if err := m.Lookup(uint32(1), &host); err != nil || host == 0 {
		return self, 0, fmt.Errorf("whoami probe did not fire")
	}
	_ = m.Lookup(uint32(2), &hostParent)
	return uint32(host), uint32(hostParent), nil
}
