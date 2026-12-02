//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func canarySysinfo() error {
	var si unix.Sysinfo_t
	return unix.Sysinfo(&si)
}

// canaryConnect starts a TCP connection to 127.0.0.1:canaryNetPort. The
// sensor reports the attempt itself (SYN sent), so a refused or still pending
// connection counts as done; only errors raised before that are failures.
func canaryConnect() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	err = unix.Connect(fd, &unix.SockaddrInet4{Port: canaryNetPort, Addr: [4]byte{127, 0, 0, 1}})
	if err == nil || errors.Is(err, unix.EINPROGRESS) || errors.Is(err, unix.ECONNREFUSED) {
		return nil
	}
	return err
}

// setPdeathsig makes the kernel kill the canary child if Aurora dies.
func setPdeathsig(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
