package seccomp

import (
	"errors"
	"fmt"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func sortedNames(a Arch) []string {
	var names []string
	for _, name := range tables[a].names {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// As in Elastic's TestPolicyAssembleLongList, vary every prefix length.
// Check both sides of each boundary, an action after the list and a miss.
func TestLongLists(t *testing.T) {
	for a := range tables {
		names := sortedNames(a)
		last := names[len(names)-1]
		names = names[:len(names)-1]
		for n := 1; n <= len(names); n++ {
			p := Policy{Default: KillProcess(), Groups: []Group{
				{Action: Allow(), Names: names[:n]},
				{Action: Trace(19), Names: []string{last}},
			}}
			vm := compileVM(t, p, a)
			for i, name := range names {
				nr, _ := a.Number(name)
				want := uint32(unix.SECCOMP_RET_KILL_PROCESS)
				if i < n {
					want = unix.SECCOMP_RET_ALLOW
				}
				if got := run(t, vm, a, nr); got != want {
					t.Fatalf("%s n=%d i=%d %s got %#x want %#x", a, n, i, name, got, want)
				}
			}
			nr, _ := a.Number(last)
			if run(t, vm, a, nr) != unix.SECCOMP_RET_TRACE|19 || run(t, vm, "foreign", nr) != unix.SECCOMP_RET_KILL_PROCESS {
				t.Fatalf("%s n=%d tail", a, n)
			}
		}
	}
}

func TestLongAlternatives(t *testing.T) {
	var rules []Rule
	for i := range 20 {
		var all []Condition
		for j := range 6 {
			all = append(all, Condition{Index: uint32(j), Op: Equal, Value: uint64(i*6 + j)})
		}
		rules = append(rules, Rule{Name: "write", All: all})
	}
	p := Policy{Default: Errno(syscall.EPERM), Groups: []Group{{Action: Allow(), Rules: rules}}}
	vm := compileVM(t, p, AMD64)
	nr, _ := AMD64.Number("write")
	for i := range rules {
		var args [6]uint64
		for j := range args {
			args[j] = uint64(i*6 + j)
		}
		if run(t, vm, AMD64, nr, args[:]...) != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("rule %d", i)
		}
		for j := range args {
			bad := args
			bad[j]++
			if run(t, vm, AMD64, nr, bad[:]...) != unix.SECCOMP_RET_ERRNO|1 {
				t.Fatalf("rule %d arg %d", i, j)
			}
		}
	}
}

func BenchmarkDispatch(b *testing.B) {
	names := sortedNames(AMD64)[:300]
	for _, i := range []int{0, 150, 299} {
		b.Run(fmt.Sprint(i), func(b *testing.B) {
			p := Policy{Default: KillProcess(), Groups: []Group{{Action: Allow(), Names: names}}}
			vm := compileVM(b, p, AMD64)
			nr, _ := AMD64.Number(names[i])
			data := packet(AMD64, nr)
			f, _ := p.CompileFor(AMD64)
			for b.Loop() {
				if got, err := vm.Run(data); err != nil || got != unix.SECCOMP_RET_ALLOW {
					b.Fatal(got, err)
				}
			}
			b.ReportMetric(float64(len(f)), "insns")
		})
	}
}

// AMD64 prologue plus default = 7. Single-name groups cost 2 each,
// two-name groups cost 3. Exercise the exact per-program kernel cap.
func TestInstructionLimit(t *testing.T) {
	for _, size := range []int{4095, 4096, 4097} {
		p := Policy{Default: KillProcess()}
		remaining := size - 7
		if remaining%2 != 0 {
			p.Groups = append(p.Groups, Group{Action: Allow(), Names: []string{"read", "write"}})
			remaining -= 3
		}
		for range remaining / 2 {
			p.Groups = append(p.Groups, Group{Action: Allow(), Names: []string{"close"}})
		}
		f, err := p.CompileFor(AMD64)
		if size > 4096 {
			if err == nil || f != nil {
				t.Fatal("oversize accepted")
			}
		} else if err != nil || len(f) != size {
			t.Fatalf("size %d got %d, %v", size, len(f), err)
		}
	}
}

func TestSharedConditionalDispatch(t *testing.T) {
	// Cross the uint8 branch boundary repeatedly with a different syscall
	// between alternatives. Never merge across action groups.
	for _, n := range []int{2, 8, 250, 251, 252, 253, 254, 255, 256, 257, 500, 1000} {
		g := Group{Action: Allow()}
		for i := range n {
			if i == 1 {
				g.Rules = append(g.Rules, Rule{Name: "write", All: []Condition{{Op: Equal, Value: 7}}})
			}
			g.Rules = append(g.Rules, Rule{Name: "read", All: []Condition{{Op: Equal, Value: uint64(i)}}})
		}
		p := Policy{Default: Errno(syscall.EPERM), Groups: []Group{g, {Action: Errno(syscall.EACCES), Names: []string{"read"}}}}
		code, err := p.CompileFor(AMD64)
		if err != nil || len(code) > n+32 {
			t.Fatalf("%d alternatives: %d instructions, %v", n, len(code), err)
		}
		vm := compileVM(t, p, AMD64)
		for i := range n {
			if run(t, vm, AMD64, 0, uint64(i)) != unix.SECCOMP_RET_ALLOW {
				t.Fatalf("missed read alternative %d of %d", i, n)
			}
		}
		for _, tc := range []struct {
			nr   uint32
			arg  uint64
			want uint32
		}{
			{0, uint64(n), unix.SECCOMP_RET_ERRNO | uint32(syscall.EACCES)},
			{0, 1 << 32, unix.SECCOMP_RET_ERRNO | uint32(syscall.EACCES)},
			{1, 7, unix.SECCOMP_RET_ALLOW},
			{1, 0, unix.SECCOMP_RET_ERRNO | uint32(syscall.EPERM)},
			{2, 7, unix.SECCOMP_RET_ERRNO | uint32(syscall.EPERM)},
		} {
			if got := run(t, vm, AMD64, tc.nr, tc.arg); got != tc.want {
				t.Fatalf("%d alternatives: %+v got %#x", n, tc, got)
			}
		}
	}
}

func TestOversizedGroup(t *testing.T) {
	// Reject unavoidably oversized inputs before looking up invalid names
	// or compiling invalid conditions. Also cover expansion during emission.
	for name, g := range map[string]Group{
		"names":         {Names: make([]string, 4096)},
		"block returns": {Names: make([]string, 4080)},
		"rules":         {Rules: make([]Rule, 4096)},
		"conditions":    {Rules: []Rule{{Name: "read", All: make([]Condition, 4096)}}},
		"expanded":      {Rules: []Rule{{Name: "read", All: slices.Repeat([]Condition{{Op: Equal}}, 1100)}}},
	} {
		g.Action = Allow()
		p := Policy{Default: KillProcess(), Groups: []Group{g}}
		if f, err := p.CompileFor(AMD64); f != nil || !errors.Is(err, errTooLarge) {
			t.Errorf("%s: got %d instructions, %v", name, len(f), err)
		}
	}
}

func TestConstantConditionLimit(t *testing.T) {
	// 7 fixed instructions, dispatch, a long jump and one instruction per constant.
	for _, n := range []int{4087, 4088} {
		r := Rule{Name: "read", All: slices.Repeat([]Condition{{Op: BitsNotSet}}, n)}
		p := Policy{Default: KillProcess(), Groups: []Group{{Action: Allow(), Rules: []Rule{r}}}}
		f, err := p.CompileFor(AMD64)
		if n == 4088 {
			if f != nil || !errors.Is(err, errTooLarge) {
				t.Fatalf("oversized dispatch: %d, %v", len(f), err)
			}
			continue
		}
		if err != nil || len(f) != 4096 {
			t.Fatalf("exact limit: %d, %v", len(f), err)
		}
	}
}

func TestEqualityListBoundaries(t *testing.T) {
	first := Condition{Op: Equal, Index: 1, Low32: true, Value: 7}
	compile := func(a, b Condition) Policy {
		return Policy{Default: KillProcess(), Groups: []Group{{Action: Allow(), Rules: []Rule{
			{Name: "read", All: []Condition{a}}, {Name: "read", All: []Condition{b}},
		}}}}
	}
	for _, bad := range []Condition{
		{Op: Equal, Index: 1, Low32: true, Value: 8, Mask: 1},
		{Op: Equal, Index: 6, Low32: true},
		{Op: Equal, Index: 1, Low32: true, Value: 1 << 32},
	} {
		if _, err := compile(bad, bad).CompileFor(AMD64); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Different upper words must not be combined, even when both
	// alternatives compare the full argument.
	full := compile(Condition{Op: Equal, Value: 7}, Condition{Op: Equal, Value: 1<<32 | 8})
	vm := compileVM(t, full, AMD64)
	for _, tc := range []struct {
		arg   uint64
		allow bool
	}{{7, true}, {8, false}, {1<<32 | 7, false}, {1<<32 | 8, true}} {
		if got := run(t, vm, AMD64, 0, tc.arg); (got == unix.SECCOMP_RET_ALLOW) != tc.allow {
			t.Errorf("mixed upper words: input %#x returned %#x", tc.arg, got)
		}
	}

	for _, second := range []Condition{
		{Op: Equal, Index: 1, Low32: true, Value: 8},
		{Op: Equal, Index: 1, Value: 8},
		{Op: Equal, Index: 0, Low32: true, Value: 8},
		{Op: NotEqual, Index: 1, Low32: true, Value: 8},
	} {
		p := compile(first, second)
		f, err := p.CompileFor(AMD64)
		if err != nil {
			t.Fatal(err)
		}
		if second.Low32 && second.Index == 1 && second.Op == Equal && len(f) != 12 {
			t.Fatalf("expected one shared argument load, got %d instructions", len(f))
		}
		vm := filterVM(t, f)
		for _, arg := range []uint64{0, 7, 8, 1<<32 | 7, 1<<32 | 8} {
			args := []uint64{0, arg}
			want := matches(first, arg) || matches(second, args[second.Index])
			if got := run(t, vm, AMD64, 0, args...); (got == unix.SECCOMP_RET_ALLOW) != want {
				t.Errorf("second=%+v args=%v returned %#x", second, args, got)
			}
		}
	}
}

func BenchmarkEqualityList(b *testing.B) {
	for _, n := range []int{8, 256, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			g := Group{Action: Allow()}
			for i := range n {
				g.Rules = append(g.Rules, Rule{Name: "ioctl", All: []Condition{{Index: 1, Op: Equal, Value: uint64(i), Low32: true}}})
			}
			f, err := (Policy{Default: KillProcess(), Groups: []Group{g}}).CompileFor(AMD64)
			if err != nil {
				b.Fatal(err)
			}
			vm := filterVM(b, f)
			nr, _ := AMD64.Number("ioctl")
			data := packet(AMD64, nr, 0, uint64(n-1))
			for b.Loop() {
				if got, err := vm.Run(data); err != nil || got != unix.SECCOMP_RET_ALLOW {
					b.Fatal(got, err)
				}
			}
			b.ReportMetric(float64(len(f)), "insns")
		})
	}
}
