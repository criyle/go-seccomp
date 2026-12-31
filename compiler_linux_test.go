package seccomp

import (
	"encoding/binary"
	"syscall"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// The VM reads network-order words. Linux stores each little-endian
// 64-bit argument as a low word followed by a high word on these ABIs.
func compileVM(t testing.TB, p Policy, a Arch) *bpf.VM {
	t.Helper()
	f, err := p.CompileFor(a)
	if err != nil {
		t.Fatal(err)
	}
	return filterVM(t, f)
}

func filterVM(t testing.TB, f []syscall.SockFilter) *bpf.VM {
	t.Helper()
	raw := make([]bpf.RawInstruction, len(f))
	for i, s := range f {
		raw[i] = bpf.RawInstruction{Op: s.Code, Jt: s.Jt, Jf: s.Jf, K: s.K}
	}
	ins, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("invalid instructions")
	}
	vm, err := bpf.NewVM(ins)
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

func run(t *testing.T, vm *bpf.VM, a Arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	data := packet(a, nr, args...)
	v, err := vm.Run(data)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(v)
}

func TestGroups(t *testing.T) {
	p := Policy{Default: Errno(syscall.EPERM), Groups: []Group{
		{Action: Errno(syscall.ENOSYS), Names: []string{"copy_file_range"}},
		{Action: Errno(syscall.EINVAL), Names: []string{"sendfile", "splice"}},
		{Action: Allow(), Rules: []Rule{
			{Name: "socket", All: []Condition{{Index: 0, Op: Equal, Value: 1}, {Index: 1, Op: Equal, Value: 2}}},
			{Name: "socket", All: []Condition{{Index: 0, Op: Equal, Value: 10}}},
		}},
		{Action: Trace(73), Names: []string{"execve"}},
		{Action: Allow(), Names: []string{"read", "sendfile"}},
	}}
	for a := range tables {
		vm := compileVM(t, p, a)
		for _, tc := range []struct {
			name string
			x, y uint64
			want uint32
		}{
			{"read", 0, 0, unix.SECCOMP_RET_ALLOW},
			{"copy_file_range", 0, 0, unix.SECCOMP_RET_ERRNO | uint32(syscall.ENOSYS)},
			{"sendfile", 0, 0, unix.SECCOMP_RET_ERRNO | uint32(syscall.EINVAL)},
			{"splice", 0, 0, unix.SECCOMP_RET_ERRNO | uint32(syscall.EINVAL)},
			{"socket", 1, 2, unix.SECCOMP_RET_ALLOW},
			{"socket", 1, 3, unix.SECCOMP_RET_ERRNO | 1},
			{"socket", 10, 0, unix.SECCOMP_RET_ALLOW},
			{"execve", 0, 0, unix.SECCOMP_RET_TRACE | 73},
			{"write", 0, 0, unix.SECCOMP_RET_ERRNO | 1},
		} {
			nr, ok := a.Number(tc.name)
			if !ok {
				t.Fatalf("%s missing %s", a, tc.name)
			}
			if name, ok := a.Name(nr); !ok || name != tc.name {
				t.Fatalf("reverse lookup %s/%s", a, tc.name)
			}
			if got := run(t, vm, a, nr, tc.x, tc.y); got != tc.want {
				t.Errorf("%s %+v got %#x", a, tc, got)
			}
		}
		socket, _ := a.Number("socket")
		read, _ := a.Number("read")
		if run(t, vm, a, socket, uint64(read), 2) != unix.SECCOMP_RET_ERRNO|1 {
			t.Errorf("%s missing syscall reload", a)
		}
		if run(t, vm, "foreign", read) != unix.SECCOMP_RET_KILL_PROCESS {
			t.Fatal("foreign architecture")
		}
	}
}

func TestComparisons(t *testing.T) {
	values := []uint64{0, 1, 2, 3, 0xffffffff, 1 << 32, 1<<32 | 1, 1 << 63, ^uint64(0)}
	for op := Equal; op <= MaskedEqual; op++ {
		for _, low := range []bool{false, true} {
			for _, v := range values {
				if low && v>>32 != 0 {
					continue
				}
				c := Condition{Index: 5, Op: op, Value: v, Low32: low}
				if op == MaskedEqual {
					c.Mask = v | 3
				}
				p := Policy{Default: KillThread(), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "read", All: []Condition{c}}}}}}
				vm := compileVM(t, p, AMD64)
				for _, input := range values {
					x := input
					if low {
						x = uint64(uint32(x))
					}
					yes := map[Op]bool{Equal: x == v, NotEqual: x != v, LessThan: x < v, LessOrEqual: x <= v, GreaterThan: x > v, GreaterOrEqual: x >= v, BitsSet: x&v != 0, BitsNotSet: x&v == 0, MaskedEqual: x&c.Mask == v}[op]
					got := run(t, vm, AMD64, 0, 0, 0, 0, 0, 0, input)
					if (got == unix.SECCOMP_RET_ALLOW) != yes {
						t.Fatalf("%+v input %#x got %#x", c, input, got)
					}
				}
			}
		}
	}
}

func TestInvalidPolicies(t *testing.T) {
	for _, p := range []Policy{
		{}, {Default: Errno(0)}, {Default: Errno(4096)},
		{Default: Allow(), Groups: []Group{{Action: Errno(65537), Names: []string{"read"}}}},
		{Default: Allow(), Groups: []Group{{Action: Allow()}}},
		{Default: Allow(), Groups: []Group{{Names: []string{"read"}}}},
		{Default: Allow(), Groups: []Group{{Action: Allow(), Names: []string{"unknown"}}}},
		{Default: Allow(), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "unknown", All: []Condition{{Op: Equal}}}}}}},
		{Default: Allow(), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "read"}}}}},
	} {
		if f, err := p.CompileFor(AMD64); err == nil || f != nil {
			t.Fatalf("accepted %+v", p)
		}
	}
	for _, c := range []Condition{{}, {Index: 6, Op: Equal}, {Op: Equal, Mask: 1}, {Op: MaskedEqual, Mask: 2, Value: 1}, {Op: Equal, Low32: true, Value: 1 << 32}} {
		p := Policy{Default: Allow(), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "read", All: []Condition{c}}}}}}
		if _, err := p.CompileFor(AMD64); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestLongRule(t *testing.T) {
	conditions := make([]Condition, 1100)
	for i := range conditions {
		conditions[i] = Condition{Op: Equal, Value: 1}
	}
	policy := func(n int) Policy {
		return Policy{Default: Errno(syscall.EACCES), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "read", All: conditions[:n]}}}}}
	}
	vm := compileVM(t, policy(900), AMD64)
	if run(t, vm, AMD64, 0, 0) != unix.SECCOMP_RET_ERRNO|uint32(syscall.EACCES) || run(t, vm, AMD64, 0, 1) != unix.SECCOMP_RET_ALLOW {
		t.Fatal("long rule")
	}
	if _, err := policy(1100).Compile(); err == nil {
		t.Fatal("accepted oversized program")
	}
}

func TestGroupValidation(t *testing.T) {
	p := Policy{Default: Errno(4095), Groups: []Group{{
		Action: Allow(), Names: []string{"newfstatat"}, Rules: []Rule{{Name: "fstatat", All: []Condition{{Op: Equal}}}},
	}}}
	if _, err := p.CompileFor(ARM64); err == nil {
		t.Fatal("accepted conditional and unconditional aliases")
	}
	p.Groups = nil
	if _, err := p.CompileFor("unknown"); err == nil {
		t.Fatal("accepted unknown ABI")
	}
	if got := run(t, compileVM(t, p, AMD64), AMD64, 0); got != unix.SECCOMP_RET_ERRNO|4095 {
		t.Fatalf("default errno = %#x", got)
	}
}

func TestRepeatedIndex(t *testing.T) {
	p := Policy{Default: Errno(syscall.EPERM), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "ioctl", All: []Condition{
		{Index: 1, Op: LessOrEqual, Value: 0xffffffff},
		{Index: 1, Op: NotEqual, Value: unix.TIOCSTI},
		{Index: 1, Op: NotEqual, Value: unix.TIOCLINUX},
	}}}}}}
	vm := compileVM(t, p, AMD64)
	nr, _ := AMD64.Number("ioctl")
	for _, request := range []uint64{unix.TIOCSTI, unix.TIOCLINUX, 1 << 32, unix.TIOCGWINSZ} {
		got := run(t, vm, AMD64, nr, 3, request)
		if (got == unix.SECCOMP_RET_ALLOW) != (request == unix.TIOCGWINSZ) {
			t.Fatalf("request %#x returned %#x", request, got)
		}
	}
}

func packet(a Arch, nr uint32, args ...uint64) []byte {
	data := make([]byte, 64)
	binary.BigEndian.PutUint32(data, nr)
	binary.BigEndian.PutUint32(data[4:], tables[a].audit)
	for i, v := range args {
		binary.BigEndian.PutUint32(data[16+i*8:], uint32(v))
		binary.BigEndian.PutUint32(data[20+i*8:], uint32(v>>32))
	}
	return data
}

func TestMaskedWords(t *testing.T) {
	for _, op := range []Op{MaskedEqual, BitsSet, BitsNotSet} {
		for _, mask := range []uint64{0, 3, 3 << 32, 0xffffffff00000000} {
			c := Condition{Op: op, Index: 5, Value: mask}
			if op == MaskedEqual {
				c.Mask = mask
				c.Value &= 1<<32 | 1
			}
			p := Policy{Default: KillProcess(), Groups: []Group{{Action: Allow(), Rules: []Rule{{Name: "read", All: []Condition{c}}}}}}
			f, err := p.CompileFor(AMD64)
			if err != nil {
				t.Fatal(err)
			}
			// Prologue, dispatch and fallback cost eight instructions.
			want := 11 // one load, comparison and return
			if mask == 0 {
				want = 9
			} else if op == MaskedEqual && mask != 0xffffffff00000000 {
				want++
			}
			if len(f) != want {
				t.Errorf("%+v: %d instructions, want %d", c, len(f), want)
			}
			vm := filterVM(t, f)
			for _, x := range []uint64{0, 1, 2, 1 << 32, 2 << 32, 1<<32 | 2, ^uint64(0)} {
				got := run(t, vm, AMD64, 0, 0, 0, 0, 0, 0, x)
				if (got == unix.SECCOMP_RET_ALLOW) != matches(c, x) {
					t.Errorf("%+v input %#x returned %#x", c, x, got)
				}
			}
		}
	}
}
