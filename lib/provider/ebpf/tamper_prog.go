package ebpf

import (
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// tamperProgInsns is PROG_INSNS of bpf/tamper_hooks.c.
const tamperProgInsns = 28

// bpfProgDesc mirrors struct prog_desc in tamper_hooks.c: a program that was
// loaded, as the kernel holds it after verification.
type bpfProgDesc struct {
	Type    uint32
	ID      uint32
	InsnCnt uint32
	MapCnt  uint32
	Name    string
	// Insns holds InsnCnt instructions of 8 bytes, or nothing if the program
	// has more than tamperProgInsns.
	Insns []byte
}

// decodeProgDesc reads the description that takes the place of the path in
// load events. The tracepoint fallback sends none (Type is 0).
func decodeProgDesc(b *[tamperPathBytes]byte) bpfProgDesc {
	d := bpfProgDesc{
		Type:    binary.LittleEndian.Uint32(b[0:]),
		ID:      binary.LittleEndian.Uint32(b[4:]),
		InsnCnt: binary.LittleEndian.Uint32(b[8:]),
		MapCnt:  binary.LittleEndian.Uint32(b[12:]),
		Name:    cleanText(nullTermStr(b[16:32], 16)),
	}
	if d.InsnCnt <= tamperProgInsns {
		d.Insns = b[32 : 32+8*d.InsnCnt]
	}
	return d
}

func (d *bpfProgDesc) String() string {
	return fmt.Sprintf("%s eBPF program %q (id %d)", bpfProgTypeName(d.Type), d.Name, d.ID)
}

// probeHelpers are helpers that can do no harm in a program that has no maps
// and stores nothing: their result stays on the program's own stack. They are
// the ones libbpf tests for. The names are the kernel's symbols.
var probeHelpers = map[string]bool{
	"bpf_get_func_ip_kprobe":      true,
	"bpf_get_attach_cookie_trace": true,
	"bpf_probe_read_kernel":       true,
}

// inert reports whether a program can neither observe nor interfere with
// anything, wherever it is attached. libbpf loads such programs to find out
// what the kernel supports, and so does everything that uses it, for example
// each "systemd --user" that starts.
//
// Only what the program can do counts, never who loaded it or what it is
// called, so nothing useful to an attacker passes. It
//   - is a kprobe or tracepoint program: their return value affects no other
//     eBPF program (fmod_ret or LSM programs can deny with it),
//   - has no maps, so it can't pass on anything,
//   - stores nothing and calls only probeHelpers,
//   - has no backward jump, so it can't burn CPU time either.
//
// immNames maps the call immediates to helper names (helperImmNames). A helper
// that it doesn't name makes the program not inert.
func (d *bpfProgDesc) inert(immNames map[int64]string) bool {
	switch ebpf.ProgramType(d.Type) {
	case ebpf.Kprobe, ebpf.TracePoint:
	default:
		return false
	}
	if d.MapCnt != 0 || len(d.Insns) == 0 {
		return false
	}
	for i := 0; i+8 <= len(d.Insns); i += 8 {
		op := asm.OpCode(d.Insns[i])
		src := d.Insns[i+1] >> 4
		off := int16(binary.LittleEndian.Uint16(d.Insns[i+2:]))
		imm := int32(binary.LittleEndian.Uint32(d.Insns[i+4:]))

		switch op.Class() {
		case asm.ALUClass, asm.ALU64Class, asm.LdXClass:
		case asm.LdClass:
			// Only a plain 64-bit constant, which takes two slots. Other
			// sources are maps, functions and kernel variables.
			if op != asm.LoadImmOp(asm.DWord) || src != 0 {
				return false
			}
			i += 8
		case asm.JumpClass, asm.Jump32Class:
			switch jump := op & 0xf0; jump {
			case 0x90: // exit
			case 0x80: // call: of a subprogram, or of a helper
				if src == 0 && !probeHelpers[immNames[int64(imm)]] || src > uint8(asm.PseudoCall) {
					return false
				}
			case 0xe0: // may_goto
				return false
			default:
				// A 32-bit unconditional jump has its offset in imm.
				if off < 0 || jump == 0 && imm < 0 {
					return false
				}
			}
		default: // stores
			return false
		}
	}
	return true
}
