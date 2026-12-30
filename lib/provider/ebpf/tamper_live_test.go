//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// Live anti-tamper test. Needs root, BPF-LSM and bpftool; opt in with
//
//	AURORA_LIVE_TAMPER_TEST=1 go test ./lib/provider/ebpf -run TestLiveTamper -v
//
// The test process is the protected "Aurora"; child shells play the attacker.
// Enforcement only lasts until the sensor is closed at the end of the test.
func TestLiveTamper(t *testing.T) {
	if os.Getenv("AURORA_LIVE_TAMPER_TEST") != "1" {
		t.Skip("set AURORA_LIVE_TAMPER_TEST=1 (root + BPF-LSM required)")
	}
	run := func(mode string, enforce bool) {
		t.Run(mode, func(t *testing.T) {
			s, err := NewTamperSensor(uint32(os.Getpid()), enforce)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if enforce && !s.Enforcing() {
				t.Fatalf("enforcement not active: %v", s.EnforceError())
			}

			// Protect the sensor's own programs, as the agent does.
			s.ProtectObjects(s.OwnObjects())

			var mu sync.Mutex
			var alerts []TamperAlert
			go s.Run(func(a TamperAlert) { mu.Lock(); alerts = append(alerts, a); mu.Unlock() })
			time.Sleep(300 * time.Millisecond)

			pid := fmt.Sprint(os.Getpid())
			// SIGCONT is harmless if enforcement were to fail.
			killOut, killErr := exec.Command("sh", "-c", "kill -s CONT "+pid).CombinedOutput()
			// Same signal to a non-main thread id (the old tracepoint sensor
			// only knew the tgid).
			tid := otherThreadID(t)
			tidOut, tidErr := exec.Command("sh", "-c", "kill -s CONT "+tid).CombinedOutput()
			bpfOut, bpfErr := exec.Command("bpftool", "prog", "show").CombinedOutput()
			time.Sleep(500 * time.Millisecond)

			mu.Lock()
			defer mu.Unlock()
			kinds := map[string]bool{}
			blocked := false
			signalActors := map[string]bool{}
			for _, a := range alerts {
				kinds[a.Kind] = true
				if a.Kind == "signal" {
					signalActors[a.Fields["actor_pid"]] = true
				}
				blocked = blocked || a.Fields["blocked"] == "true"
				t.Logf("alert: [%s] %s blocked=%s", a.Severity, a.Message, a.Fields["blocked"])
			}
			if !kinds["signal"] {
				t.Error("no signal alert")
			}
			if len(signalActors) < 2 {
				t.Errorf("thread-id signal not reported (signal actors: %v)", signalActors)
			}
			if !kinds["bpf-management"] {
				t.Error("no bpf-management alert")
			}
			if enforce {
				if killErr == nil {
					t.Errorf("kill was not denied: %s", killOut)
				}
				if tidErr == nil {
					t.Errorf("thread-id kill was not denied: %s", tidOut)
				}
				if bpfErr == nil {
					t.Errorf("bpftool prog show was not denied: %s", firstLine(bpfOut))
				}
				if !blocked {
					t.Error("no alert marked blocked")
				}
			} else {
				if killErr != nil || tidErr != nil {
					t.Errorf("detect mode must not block kill: %v %s / %v %s", killErr, killOut, tidErr, tidOut)
				}
				if bpfErr != nil {
					t.Errorf("detect mode must not block bpftool: %v", bpfErr)
				}
				if blocked {
					t.Error("detect mode reported blocked=true")
				}
			}
		})
	}
	run("detect", false)
	run("enforce", true)
}

func firstLine(b []byte) string {
	return strings.SplitN(string(b), "\n", 2)[0]
}

// otherThreadID returns a thread id of this process other than its tgid.
func otherThreadID(t *testing.T) string {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	self := fmt.Sprint(os.Getpid())
	for _, e := range ents {
		if e.Name() != self {
			return e.Name()
		}
	}
	t.Skip("single-threaded")
	return ""
}

// bpfActorEnv makes the test binary act as another process that uses bpf(2):
// see TestLiveTamperBPFActors.
const bpfActorEnv = "AURORA_TEST_BPF_ACTOR"

// TestLiveTamperBPFActors checks which bpf(2) calls by other processes raise
// an alert, on the security hooks and on the tracepoint fallback. Needs root,
// opt in as for TestLiveTamper.
func TestLiveTamperBPFActors(t *testing.T) {
	if role := os.Getenv(bpfActorEnv); role != "" {
		bpfActor(role)
		return
	}
	if os.Getenv("AURORA_LIVE_TAMPER_TEST") != "1" {
		t.Skip("set AURORA_LIVE_TAMPER_TEST=1 (root required)")
	}
	act := func(t *testing.T, role string, id uint32) (pid int) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestLiveTamperBPFActors$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s:%d", bpfActorEnv, role, id))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", role, err, out)
		}
		return cmd.Process.Pid
	}
	const none = ""
	cases := []struct {
		role            string
		hooks, fallback string // kind and level of the alert expected
	}{
		{"refused-load", none, none},
		{"refused-attach", none, none},
		{"refused-link", none, none},
		{"probe", none, "bpf-program-load high"}, // the fallback can't see the program
		{"load", "bpf-program-load high", "bpf-program-load high"},
		{"get-then-load", "bpf-program-load high", "bpf-management medium"},
		{"get", none, "bpf-management medium"}, // nor whose object it is
		{"get-pinned", none, "bpf-management medium"},
		{"attach", "bpf-program-attach high", "bpf-program-load high"},
		{"own-link", "bpf-management critical", "bpf-management critical"},
		{"foreign-then-own-link", "bpf-management critical", "bpf-management critical"},
	}
	run := func(name string, start func(*TamperSensor) error, want func(i int) string) {
		t.Run(name, func(t *testing.T) {
			s := &TamperSensor{pid: uint32(os.Getpid()), bootNanos: bootTimeNanos()}
			if err := start(s); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			own := s.OwnObjects()
			s.ProtectObjects(own)
			foreign, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SocketFilter, License: "GPL",
				Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
			if err != nil {
				t.Fatal(err)
			}
			defer foreign.Close()
			info, err := foreign.Info()
			if err != nil {
				t.Fatal(err)
			}
			foreignID, _ := info.ID()

			var mu sync.Mutex
			kinds := map[string][]string{} // by actor pid
			go s.Run(func(a TamperAlert) {
				mu.Lock()
				defer mu.Unlock()
				pid := a.Fields["actor_pid"]
				kinds[pid] = append(kinds[pid], a.Kind+" "+a.Severity)
				t.Logf("%s: %s (object %s)", a.Severity, a.Message, a.Fields["bpf_object_id"])
			})
			pids := make([]int, len(cases))
			for i, c := range cases {
				id := uint32(foreignID)
				if strings.HasSuffix(c.role, "-link") {
					id = own.Links[0]
				}
				pids[i] = act(t, c.role, id)
			}
			time.Sleep(500 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			for i, c := range cases {
				got := kinds[fmt.Sprint(pids[i])]
				if w := want(i); w == none && len(got) > 0 || w != none && !slices.Contains(got, w) {
					t.Errorf("%s: alerts %q, want %q", c.role, got, w)
				}
			}
		})
	}
	run("hooks", (*TamperSensor).initHooks, func(i int) string { return cases[i].hooks })
	run("fallback", (*TamperSensor).initTracepoints, func(i int) string { return cases[i].fallback })
}

// bpfActor performs one role of TestLiveTamperBPFActors and exits.
func bpfActor(arg string) {
	role, idText, _ := strings.Cut(arg, ":")
	id, _ := strconv.ParseUint(idText, 10, 32)
	fail := func(format string, args ...any) {
		fmt.Printf(format+"\n", args...)
		os.Exit(1)
	}
	// Calls a helper that is not on the list for feature probes.
	watcher := &ebpf.ProgramSpec{Name: "watcher", Type: ebpf.RawTracepoint, License: "GPL",
		Instructions: asm.Instructions{asm.FnKtimeGetNs.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return()}}
	load := func(spec *ebpf.ProgramSpec) *ebpf.Program {
		p, err := ebpf.NewProgram(spec)
		if err != nil {
			fail("loading: %v", err)
		}
		return p
	}
	runtime.LockOSThread() // "get-then-load" is about one thread
	var prog *ebpf.Program
	if role == "refused-attach" {
		prog = load(&ebpf.ProgramSpec{Type: ebpf.SocketFilter, License: "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	}
	if strings.HasPrefix(role, "refused-") {
		if err := syscall.Setresuid(65534, 65534, 65534); err != nil {
			fail("setresuid: %v", err)
		}
	}
	switch role {
	case "refused-load":
		if _, err := ebpf.NewProgram(watcher); !errors.Is(err, os.ErrPermission) {
			fail("load as nobody: %v, want EPERM", err)
		}
	case "refused-attach":
		if _, err := link.AttachRawLink(link.RawLinkOptions{Target: 1, Program: prog, Attach: ebpf.AttachTraceKprobeMulti}); err == nil {
			fail("attach as nobody was permitted")
		}
	case "refused-link":
		if _, err := link.NewFromID(link.ID(id)); !errors.Is(err, os.ErrPermission) {
			fail("link as nobody: %v, want EPERM", err)
		}
	case "own-link", "foreign-then-own-link":
		if role == "foreign-then-own-link" {
			_, _ = ebpf.LoadPinnedMap("/sys/fs/bpf/aurora-test-no-such-pin", nil)
		}
		if _, err := link.NewFromID(link.ID(id)); err != nil {
			fail("link: %v", err)
		}
	case "probe":
		load(&ebpf.ProgramSpec{Type: ebpf.Kprobe, License: "GPL",
			Instructions: asm.Instructions{asm.FnGetFuncIp.Call(), asm.Return()}})
	case "load":
		load(watcher)
	case "get", "get-then-load":
		if _, err := ebpf.NewProgramFromID(ebpf.ProgramID(id)); err != nil {
			fail("program: %v", err)
		}
		if role == "get-then-load" {
			load(watcher)
		}
	case "get-pinned":
		// That it fails doesn't matter: the fallback sees the call, not its result.
		if _, err := ebpf.LoadPinnedMap("/sys/fs/bpf/aurora-test-no-such-pin", nil); err == nil {
			fail("the pin exists")
		}
	case "attach":
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_exit", Program: load(watcher)})
		if err != nil {
			fail("attaching: %v", err)
		}
		l.Close()
	default:
		fail("unknown role %q", role)
	}
	os.Exit(0)
}
