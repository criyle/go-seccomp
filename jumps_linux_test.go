package seccomp

import (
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
	for _, n := range []int{62, 63, 64, 65, 455, 500} {
		g := Group{Action: Allow()}
		for i := range n {
			if i == 1 {
				g.Rules = append(g.Rules, Rule{Name: "write", All: []Condition{{Op: Equal, Value: 7}}})
			}
			g.Rules = append(g.Rules, Rule{Name: "read", All: []Condition{{Op: Equal, Value: uint64(i)}}})
		}
		p := Policy{Default: Errno(syscall.EPERM), Groups: []Group{g, {Action: Errno(syscall.EACCES), Names: []string{"read"}}}}
		code, err := p.CompileFor(AMD64)
		if err != nil || len(code) > 4*n+32 {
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
