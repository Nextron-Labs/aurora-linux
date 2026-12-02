// This file provides stub types that will be replaced by bpf2go-generated code
// when `go generate` is run on a Linux system. It allows the package to compile
// on any OS for development and testing of the non-BPF components.
//
// On Linux, run `go generate ./lib/provider/ebpf/` to produce the real
// implementations (*_bpfel.go, see generate.go).

//go:build !linux

package ebpf

import (
	"fmt"

	ciliumebpf "github.com/cilium/ebpf"
)

// execMonitorObjects holds the BPF objects for the exec monitor.
type execMonitorObjects struct {
	TraceSchedProcessExec *ciliumebpf.Program
	Events                *ciliumebpf.Map
	LostEvents            *ciliumebpf.Map
	SelfPids              *ciliumebpf.Map
}

func (o *execMonitorObjects) Close() error { return nil }

func loadExecMonitorObjects(objs *execMonitorObjects, opts *ciliumebpf.CollectionOptions) error {
	return fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// loadFileMonitor returns the file-creation tracepoint collection spec.
func loadFileMonitor() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// loadFileHooks returns the file-creation security-hook collection spec.
func loadFileHooks() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadFileHooksLegacy() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// netMonitorObjects holds the BPF objects for the network monitor.
type netMonitorObjects struct {
	TraceInetSockSetState *ciliumebpf.Program
	NetEvents             *ciliumebpf.Map
	NetLostEvents         *ciliumebpf.Map
	NetConfig             *ciliumebpf.Map
	SelfPids              *ciliumebpf.Map
}

func (o *netMonitorObjects) Close() error { return nil }

func loadNetMonitorObjects(objs *netMonitorObjects, opts *ciliumebpf.CollectionOptions) error {
	return fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// bpfMonitorObjects holds the BPF objects for the bpf syscall monitor.
type bpfMonitorObjects struct {
	TraceSysEnterBpf *ciliumebpf.Program
	TraceSysExitBpf  *ciliumebpf.Program
	BpfArgs          *ciliumebpf.Map
	BpfEvents        *ciliumebpf.Map
	BpfLostEvents    *ciliumebpf.Map
	SelfPids         *ciliumebpf.Map
}

func (o *bpfMonitorObjects) Close() error { return nil }

func loadBpfMonitorObjects(objs *bpfMonitorObjects, opts *ciliumebpf.CollectionOptions) error {
	return fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// loadAuditMonitor returns the audit monitor collection spec.
func loadAuditMonitor() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// loadTamperMonitor returns the tamper detection collection spec.
func loadTamperMonitor() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

// loadTamperLsm returns the tamper enforcement (BPF-LSM) collection spec.
func loadTamperLsm() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadAuditHooks() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadTamperHooks() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadWhoami() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadNetAccept() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadExecExe() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadAuditHooksLegacy() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadTamperHooksLegacy() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}

func loadSyscallHooks() (*ciliumebpf.CollectionSpec, error) {
	return nil, fmt.Errorf("BPF programs are only available on Linux; run go generate on a Linux host")
}
