//go:build !linux

package ebpf

import (
	"errors"
	"os/exec"
)

var errCanaryUnsupported = errors.New("not supported on this platform")

func canarySysinfo() error { return errCanaryUnsupported }

func canaryConnect() error { return errCanaryUnsupported }

// setPdeathsig is Linux-only (no parent-death signal elsewhere).
func setPdeathsig(*exec.Cmd) {}
