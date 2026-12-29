package ebpf

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// rawInsn encodes one eBPF instruction as the kernel stores it.
func rawInsn(op, dst, src uint8, off int16, imm int32) []byte {
	b := []byte{op, src<<4 | dst, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(b[2:], uint16(off))
	binary.LittleEndian.PutUint32(b[4:], uint32(imm))
	return b
}

func progDesc(typ ebpf.ProgramType, insns ...[]byte) bpfProgDesc {
	d := bpfProgDesc{Type: uint32(typ), InsnCnt: uint32(len(insns))}
	for _, i := range insns {
		d.Insns = append(d.Insns, i...)
	}
	return d
}

func TestInertProgram(t *testing.T) {
	const getFuncIP, readKernel, sendSignal = -78000, -86000, -90000
	imms := map[int64]string{
		getFuncIP:  "bpf_get_func_ip_kprobe",
		readKernel: "bpf_probe_read_kernel",
		sendSignal: "bpf_send_signal",
	}
	r0 := rawInsn(0xb7, 0, 0, 0, 0) // r0 = 0
	exit := rawInsn(0x95, 0, 0, 0, 0)
	call := func(imm int32) []byte { return rawInsn(0x85, 0, 0, 0, imm) }
	withMap := progDesc(ebpf.Kprobe, r0, exit)
	withMap.MapCnt = 1
	tooLong := bpfProgDesc{Type: uint32(ebpf.Kprobe), InsnCnt: tamperProgInsns + 1}

	for name, c := range map[string]struct {
		d    bpfProgDesc
		want bool
	}{
		// What libbpf loads to test the kernel's features.
		"libbpf arg:ctx probe":     {progDesc(ebpf.Kprobe, rawInsn(0x85, 0, 1, 1, 1), exit, call(getFuncIP), exit), true},
		"libbpf perf link probe":   {progDesc(ebpf.TracePoint, r0, exit), true},
		"libbpf probe_read_kernel": {progDesc(ebpf.TracePoint, rawInsn(0xbf, 1, 10, 0, 0), rawInsn(0x07, 1, 0, 0, -8), rawInsn(0xb7, 2, 0, 0, 8), rawInsn(0xb7, 3, 0, 0, 0), call(readKernel), exit), true},
		"forward jump, constant":   {progDesc(ebpf.Kprobe, rawInsn(0x18, 0, 0, 0, 1), make([]byte, 8), rawInsn(0x15, 0, 0, 1, 0), r0, exit), true},

		"dangerous helper":           {progDesc(ebpf.Kprobe, call(sendSignal), exit), false},
		"unknown helper":             {progDesc(ebpf.Kprobe, call(-5), exit), false},
		"helper by id":               {progDesc(ebpf.Kprobe, call(173), exit), false},
		"kernel function":            {progDesc(ebpf.Kprobe, rawInsn(0x85, 0, 2, 0, getFuncIP), exit), false},
		"map":                        {withMap, false},
		"map or variable address":    {progDesc(ebpf.Kprobe, rawInsn(0x18, 1, 1, 0, 1), make([]byte, 8), exit), false},
		"store to registers":         {progDesc(ebpf.Kprobe, rawInsn(0x7b, 1, 0, 128, 0), exit), false},
		"store of a constant":        {progDesc(ebpf.Kprobe, rawInsn(0x7a, 1, 0, 128, 0), exit), false},
		"loop":                       {progDesc(ebpf.Kprobe, r0, rawInsn(0x15, 0, 0, -2, 0), exit), false},
		"32-bit loop":                {progDesc(ebpf.Kprobe, r0, rawInsn(0x06, 0, 0, 0, -2), exit), false},
		"may_goto":                   {progDesc(ebpf.Kprobe, r0, rawInsn(0xe5, 0, 0, 1, 0), exit), false},
		"too long to be inspected":   {tooLong, false},
		"no instructions":            {progDesc(ebpf.Kprobe), false},
		"fmod_ret, return denies":    {progDesc(ebpf.Tracing, r0, exit), false},
		"LSM, return denies":         {progDesc(ebpf.LSM, r0, exit), false},
		"replaces another program":   {progDesc(ebpf.Extension, r0, exit), false},
		"raw tracepoint, not libbpf": {progDesc(ebpf.RawTracepoint, r0, exit), false},
	} {
		if got := c.d.inert(imms); got != c.want {
			t.Errorf("%s: inert = %v, want %v", name, got, c.want)
		}
	}

	// Without kallsyms no helper is known, so nothing that calls one passes.
	d := progDesc(ebpf.Kprobe, call(getFuncIP), exit)
	if d.inert(nil) {
		t.Error("program with an unidentified helper passes")
	}
}

func TestLoadAlertNamesTheProgram(t *testing.T) {
	e := &bpfTamperEvent{Kind: tkBPFLoad, Pid: 4242, Arg: 5}
	copy(e.Comm[:], "loader")
	binary.LittleEndian.PutUint32(e.Path[0:], uint32(ebpf.Kprobe))
	binary.LittleEndian.PutUint32(e.Path[4:], 77)
	binary.LittleEndian.PutUint32(e.Path[8:], 4000)
	copy(e.Path[16:], "hide_exec")
	s := &TamperSensor{pid: 100}
	a := s.buildAlert(e, false)
	if a.Kind != "bpf-program-load" || a.Severity != SeverityHigh || a.Fields["bpf_prog_id"] != "77" ||
		a.Fields["bpf_prog_name"] != "hide_exec" || a.Fields["bpf_prog_type"] != "KPROBE" ||
		!strings.Contains(a.Message, `"hide_exec"`) {
		t.Errorf("alert = %+v", a)
	}
	// The tracepoint fallback knows the type only.
	a = s.buildAlert(&bpfTamperEvent{Kind: tkBPFLoad, Pid: 4242, Arg: 5, Arg2: 2}, false)
	if a.Fields["bpf_prog_type"] != "KPROBE" || a.Fields["bpf_prog_id"] != "" {
		t.Errorf("fallback alert = %+v", a)
	}
}
