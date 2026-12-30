package seccomp

import (
	"encoding/binary"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Evaluate directly on uint64 values, independently of BPF word order,
// jump placement and the compiler's action encoder.
func matches(c Condition, x uint64) bool {
	if c.Low32 {
		x = uint64(uint32(x))
	}
	switch c.Op {
	case Equal:
		return x == c.Value
	case NotEqual:
		return x != c.Value
	case LessThan:
		return x < c.Value
	case LessOrEqual:
		return x <= c.Value
	case GreaterThan:
		return x > c.Value
	case GreaterOrEqual:
		return x >= c.Value
	case BitsSet:
		return x&c.Value != 0
	case BitsNotSet:
		return x&c.Value == 0
	case MaskedEqual:
		return x&c.Mask == c.Value
	}
	panic("unknown test operation")
}

func FuzzPolicy(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5}, uint64(1), uint64(0xffffffff), uint64(1<<32))
	f.Add([]byte{255, 18, 9, 8, 127, 0, 44, 18}, ^uint64(0), uint64(1<<63), uint64(3))
	f.Fuzz(func(t *testing.T, data []byte, x, y, mask uint64) {
		if len(data) == 0 || len(data) > 96 {
			return
		}
		arch := []Arch{AMD64, I386, ARM64, ARM}[data[0]%4]
		args := [6]uint64{x, y, mask, 0, 1 << 32, ^uint64(0)}
		names := [3]string{"read", "write", "close"}
		p := Policy{Default: Errno(syscall.EPERM)}
		for i, b := range data {
			if i%6 == 0 {
				p.Groups = append(p.Groups, Group{Action: Errno(syscall.Errno(2 + i/6))})
			}
			g := &p.Groups[len(p.Groups)-1]
			if i%3 == 0 || b&64 != 0 {
				g.Rules = append(g.Rules, Rule{Name: names[int(b)%len(names)]})
			}
			r := &g.Rules[len(g.Rules)-1]
			c := Condition{Index: uint32(b>>2) % 6, Op: Op(b%9) + 1, Low32: b&128 != 0, Value: args[(i+int(b))%6]}
			if c.Op == MaskedEqual {
				c.Mask = mask
				c.Value &= mask
			}
			if c.Low32 {
				c.Mask &= 0xffffffff
				c.Value &= 0xffffffff
			}
			r.All = append(r.All, c)
		}
		p.Groups = append(p.Groups, Group{Action: Allow(), Names: []string{"read"}})
		vm := compileVM(t, p, arch)
		for _, name := range names {
			want := uint32(unix.SECCOMP_RET_ERRNO | 1)
		groups:
			for i, g := range p.Groups {
				if len(g.Names) > 0 && name == "read" {
					want = unix.SECCOMP_RET_ALLOW
					break
				}
				for _, r := range g.Rules {
					if name != r.Name {
						continue
					}
					ok := true
					for _, c := range r.All {
						if !matches(c, args[c.Index]) {
							ok = false
							break
						}
					}
					if ok {
						want = unix.SECCOMP_RET_ERRNO | uint32(2+i)
						break groups
					}
				}
			}
			nr, _ := arch.Number(name)
			if got := run(t, vm, arch, nr, args[:]...); got != want {
				t.Fatalf("%s %s args=%x got %#x want %#x policy=%+v", arch, name, args, got, want, p)
			}
		}
	})
}

func FuzzInvalidCondition(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 10 {
			return
		}
		c := Condition{Index: uint32(data[0]), Op: Op(data[1]), Value: binary.LittleEndian.Uint64(data[2:]), Low32: true}
		p := Policy{Default: Allow(), Groups: []Group{{Action: KillThread(), Rules: []Rule{{Name: "read", All: []Condition{c}}}}}}
		filter, err := p.CompileFor(AMD64)
		valid := c.Index < 6 && c.Op >= Equal && c.Op <= MaskedEqual && c.Value <= 0xffffffff && (c.Op != MaskedEqual || c.Value == 0)
		if (err == nil) != valid || (filter != nil) != valid {
			t.Fatalf("condition %+v error %v", c, err)
		}
	})
}
