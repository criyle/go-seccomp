//go:build libseccomp

package seccomp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/net/bpf"
)

// Restrict the oracle to disjoint rules, distinct indices per conjunction,
// and representable operators. libseccomp can reorder and merge rules.
type referenceRule struct {
	Name  string
	Errno syscall.Errno
	Args  [][4]any
}

func referenceVM(t *testing.T, p Policy) *bpf.VM {
	t.Helper()
	ops := map[Op]string{Equal: "eq", NotEqual: "ne", LessThan: "lt", LessOrEqual: "le", GreaterThan: "gt", GreaterOrEqual: "ge", MaskedEqual: "masked"}
	if p.Default != Allow() {
		t.Fatal("reference expects allow default")
	}
	var rules []referenceRule
	for _, g := range p.Groups {
		e := syscall.Errno(g.Action.data)
		if g.Action != Errno(e) {
			t.Fatal("reference expects errno rules")
		}
		add := func(name string, all []Condition) {
			r := referenceRule{Name: name, Errno: e, Args: make([][4]any, 0, len(all))}
			for _, c := range all {
				op, a, b := ops[c.Op], c.Value, uint64(0)
				if op == "" {
					t.Fatal("unsupported reference operation")
				}
				if c.Op == MaskedEqual {
					a, b = c.Mask, c.Value
				}
				if c.Low32 {
					if c.Op != Equal {
						t.Fatal("reference only supports Low32 equality")
					}
					op, a, b = "masked", 0xffffffff, c.Value
				}
				r.Args = append(r.Args, [4]any{c.Index, op, a, b})
			}
			rules = append(rules, r)
		}
		for _, name := range g.Names {
			add(name, nil)
		}
		for _, r := range g.Rules {
			add(r.Name, r.All)
		}
	}
	arch, err := Native()
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]any{"arch": tables[arch].audit, "rules": rules})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "testdata/libseccomp.py")
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("libseccomp export: %v: %s", err, stderr.String())
	}
	if len(out) == 0 || len(out)%8 != 0 {
		t.Fatalf("invalid reference size %d", len(out))
	}
	raw := make([]syscall.SockFilter, len(out)/8)
	if err := binary.Read(bytes.NewReader(out), binary.NativeEndian, raw); err != nil {
		t.Fatal(err)
	}
	return filterVM(t, raw)
}

func compareReference(t *testing.T, p Policy) func(string, ...uint64) {
	t.Helper()
	a, err := Native()
	if err != nil {
		t.Fatal(err)
	}
	got, want := compileVM(t, p, a), referenceVM(t, p)
	return func(name string, args ...uint64) {
		t.Helper()
		nr, ok := a.Number(name)
		if !ok {
			t.Fatal(name)
		}
		x, y := run(t, got, a, nr, args...), run(t, want, a, nr, args...)
		if x != y {
			t.Fatalf("%s(%#x) go-seccomp=%#x libseccomp=%#x", name, args, x, y)
		}
	}
}

func TestLibseccompComparisons(t *testing.T) {
	names := []string{"read", "write", "close", "dup", "getpid", "getppid", "getuid", "getgid"}
	values := []uint64{0, 1, 0xffffffff, 1 << 32, 1<<32 | 3, 1 << 63, ^uint64(0)}
	for _, value := range values {
		p := Policy{Default: Allow(), Groups: []Group{{Action: Errno(syscall.ENOSYS), Names: []string{"execve", "openat"}}}}
		for i, op := range []Op{Equal, NotEqual, LessThan, LessOrEqual, GreaterThan, GreaterOrEqual, MaskedEqual, Equal} {
			c := Condition{Op: op, Value: value, Index: 0}
			if op == MaskedEqual {
				c.Mask = 0xf00000000000000f
				c.Value &= c.Mask
			}
			if i == 7 {
				c.Low32 = true
				c.Value &= 0xffffffff
			}
			p.Groups = append(p.Groups, Group{Action: Errno(syscall.Errno(10 + i)), Rules: []Rule{{Name: names[i], All: []Condition{c}}}})
		}
		check := compareReference(t, p)
		for _, name := range names {
			for _, x := range values {
				check(name, x)
				check(name, x-1)
				check(name, x+1)
			}
		}
		check("execve")
		check("openat")
		check("exit")
	}
}

func TestLibseccompEqualityLists(t *testing.T) {
	g := Group{Action: Errno(syscall.EACCES)}
	for _, v := range []uint64{1, 7, 0x802c542a, 0xffffffff} {
		g.Rules = append(g.Rules,
			Rule{Name: "read", All: []Condition{{Index: 1, Op: Equal, Low32: true, Value: v}}},
			Rule{Name: "write", All: []Condition{{Index: 1, Op: Equal, Value: 3<<32 | v}}},
		)
	}
	check := compareReference(t, Policy{Default: Allow(), Groups: []Group{g}})
	for _, hi := range []uint64{0, 3, 0xffffffff} {
		for _, lo := range []uint64{0, 1, 7, 8, 0x802c542a, 0xffffffff} {
			check("read", 0, hi<<32|lo)
			check("write", 0, hi<<32|lo)
		}
	}
}

// Exercise the two shapes in libseccomp's 05-sim-long_jumps.
func TestLibseccompLongJumps(t *testing.T) {
	a, _ := Native()
	var rules []Rule
	for i := range 100 {
		rules = append(rules, Rule{Name: "read", All: []Condition{{Op: Equal, Value: uint64(i)}, {Index: 1, Op: NotEqual, Value: 0}, {Index: 2, Op: LessThan, Value: 1<<63 - 1}}})
	}
	// Use low-numbered native calls to avoid newer syscall table differences.
	for nr := range uint32(400) {
		name, ok := a.Name(nr)
		if !ok || name == "read" || name == "write" || name == "close" {
			continue
		}
		rules = append(rules, Rule{Name: name, All: []Condition{{Op: NotEqual, Value: 0}}})
		if len(rules) == 200 {
			break
		}
	}
	p := Policy{Default: Allow(), Groups: []Group{{Action: Errno(syscall.EINVAL), Rules: rules}, {Action: Errno(syscall.EPERM), Names: []string{"write"}}}}
	check := compareReference(t, p)
	for i := range uint64(101) {
		check("read", i, 1, 42)
		check("read", i, 0, 42)
		check("read", i, 1, 1<<63)
	}
	for _, r := range rules[100:] {
		check(r.Name, 0)
		check(r.Name, 1)
	}
	check("write")
	check("close")
}

// Keep reference generation out of ordinary builds and restrict the
// oracle to operations with identical unsigned semantics on both sides.
func FuzzLibseccomp(f *testing.F) {
	ops := []Op{Equal, NotEqual, GreaterThan, GreaterOrEqual, LessThan, LessOrEqual, MaskedEqual}
	for i := range ops {
		f.Add(uint8(i), uint64(1)<<32, uint64(0xffffffff), uint64(1))
	}
	f.Fuzz(func(t *testing.T, choice uint8, value, mask, x uint64) {
		c := Condition{Op: ops[int(choice)%len(ops)], Value: value}
		if c.Op == MaskedEqual {
			c.Mask = mask
			c.Value &= mask
		}
		p := Policy{Default: Allow(), Groups: []Group{
			{Action: Errno(syscall.EACCES), Rules: []Rule{{Name: "read", All: []Condition{c, {Index: 1, Op: Equal, Value: mask}}}}},
			{Action: Errno(syscall.ENOSYS), Names: []string{"write"}},
		}}
		check := compareReference(t, p)
		for _, v := range []uint64{x, c.Value, c.Value - 1, c.Value + 1, c.Value ^ (1 << 32)} {
			check("read", v, mask)
			check("read", v, mask+1)
		}
		check("write", x)
		check("close", x)
	})
}
