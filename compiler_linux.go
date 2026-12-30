package seccomp

import (
	"fmt"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

type program []syscall.SockFilter

func (p *program) emit(code uint16, k uint32, jt, jf uint8) {
	*p = append(*p, syscall.SockFilter{Code: code, K: k, Jt: jt, Jf: jf})
}
func (p *program) load(offset uint32)                   { p.emit(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offset, 0, 0) }
func (p *program) ret(action uint32)                    { p.emit(unix.BPF_RET|unix.BPF_K, action, 0, 0) }
func (p *program) jump(op uint16, k uint32, t, f uint8) { p.emit(unix.BPF_JMP|op|unix.BPF_K, k, t, f) }

// CompileFor resolves names and emits a filter for exactly one ABI.
// The filter returns [KillProcess] for foreign audit architectures and
// ENOSYS for x32 on AMD64. Numeric [Errno] values must use the target ABI.
// Invalid policies, unsupported ABIs and filters over 4096 instructions
// return a nil filter and an error. Compilation does not query the kernel.
func (policy Policy) CompileFor(arch Arch) ([]syscall.SockFilter, error) {
	table, ok := tables[arch]
	if !ok {
		return nil, fmt.Errorf("unsupported ABI %q", arch)
	}
	fallback, err := policy.Default.encode()
	if err != nil {
		return nil, fmt.Errorf("default: %w", err)
	}
	var p program
	p.load(4) // seccomp_data.arch
	p.jump(unix.BPF_JEQ, table.audit, 1, 0)
	p.ret(unix.SECCOMP_RET_KILL_PROCESS)
	p.load(0) // seccomp_data.nr
	if arch == AMD64 {
		// Linux AMD64 ENOSYS is 38 regardless of the compiler host.
		const amd64ENOSYS = 38
		p.jump(unix.BPF_JSET, 1<<30, 0, 1)
		p.ret(unix.SECCOMP_RET_ERRNO | amd64ENOSYS)
	}
	for i, g := range policy.Groups {
		if err := p.group(arch, g, i == len(policy.Groups)-1); err != nil {
			return nil, fmt.Errorf("group %d: %w", i, err)
		}
	}
	p.ret(fallback)
	if len(p) > 4096 {
		return nil, fmt.Errorf("filter has %d instructions, maximum 4096", len(p))
	}
	return p, nil
}

func (p *program) group(arch Arch, g Group, last bool) error {
	action, err := g.Action.encode()
	if err != nil {
		return err
	}
	if len(g.Names)+len(g.Rules) == 0 {
		return fmt.Errorf("empty group")
	}
	// The accumulator holds the syscall number before each dispatch.
	unconditional := make(map[uint32]bool, len(g.Names))
	// Conditional offsets are uint8. In a block of 256 tests the first
	// match skips 255 tests to reach the shared return. Only a final
	// mismatch skips that return and continues with the next block.
	for start := 0; start < len(g.Names); start += 256 {
		block := g.Names[start:min(start+256, len(g.Names))]
		for i, name := range block {
			nr, ok := arch.Number(name)
			if !ok {
				return fmt.Errorf("unknown %s syscall %q", arch, name)
			}
			unconditional[nr] = true
			remaining := len(block) - i - 1
			var miss uint8
			if remaining == 0 {
				miss = 1
			}
			p.jump(unix.BPF_JEQ, nr, uint8(remaining), miss)
		}
		p.ret(action)
	}
	// Within a single action, alternatives for the same syscall can
	// share dispatch even if other syscall names are interleaved.
	type alternatives struct {
		nr    uint32
		rules []int
	}
	var blocks []alternatives
	byNumber := make(map[uint32]int)
	for i, r := range g.Rules {
		nr, ok := arch.Number(r.Name)
		if !ok {
			return fmt.Errorf("unknown %s syscall %q", arch, r.Name)
		}
		if unconditional[nr] {
			return fmt.Errorf("rule %d (%s): already unconditional in this group", i, r.Name)
		}
		if len(r.All) == 0 {
			return fmt.Errorf("rule %d (%s): empty conjunction", i, r.Name)
		}
		idx, found := byNumber[nr]
		if !found {
			idx = len(blocks)
			byNumber[nr] = idx
			blocks = append(blocks, alternatives{nr: nr})
		}
		blocks[idx].rules = append(blocks[idx].rules, i)
	}

	b := reverseBuilder{action: action}
	match := label{pc: -1, ret: true}
	for i, block := range slices.Backward(blocks) {
		next := b.here()
		if !last || i != len(blocks)-1 {
			b.load(0) // Only a subsequent dispatch needs nr restored.
		}
		miss := b.here()
		for _, i := range slices.Backward(block.rules) {
			r := g.Rules[i]
			pass := &match
			for j, c := range slices.Backward(r.All) {
				if err := b.condition(c, pass, &miss); err != nil {
					return fmt.Errorf("rule %d (%s), condition %d: %w", i, r.Name, j, err)
				}
				entry := b.here()
				pass = &entry
			}
			miss = *pass
		}
		b.branch(unix.BPF_JEQ, block.nr, &miss, &next)
	}
	slices.Reverse(b.program)
	*p = append(*p, b.program...)
	return nil
}

// Building backwards makes every forward destination known when a branch
// is emitted. A label counts instructions from the end, including its target.
type reverseBuilder struct {
	program
	action uint32
}
type label struct {
	pc  int
	ret bool
}

func (b *reverseBuilder) here() label { return label{pc: len(b.program)} }

// Conditional jumps have 8-bit offsets. Retarget a distant label to a
// nearby long jump (or another copy of the shared return). Earlier branches
// can reuse that target. Inserting a stub may push the other arm out of range.
func (b *reverseBuilder) branch(op uint16, k uint32, yes, no *label) {
	for {
		n := len(b.program)
		dst := yes
		if dst.pc >= 0 && n-dst.pc <= 255 {
			dst = no
			if dst.pc >= 0 && n-dst.pc <= 255 {
				b.jump(op, k, uint8(n-yes.pc), uint8(n-no.pc))
				return
			}
		}
		if dst.ret {
			b.ret(b.action)
		} else {
			b.jump(unix.BPF_JA, uint32(n-dst.pc), 0, 0)
		}
		dst.pc = len(b.program)
	}
}

func (b *reverseBuilder) condition(c Condition, pass, fail *label) error {
	if c.Index > 5 {
		return fmt.Errorf("invalid argument index %d", c.Index)
	}
	if c.Low32 && (c.Value|c.Mask)>>32 != 0 {
		return fmt.Errorf("operand exceeds 32 bits")
	}
	if c.Op != MaskedEqual && c.Mask != 0 {
		return fmt.Errorf("mask requires MaskedEqual")
	}
	if c.Op == MaskedEqual && c.Value&^c.Mask != 0 {
		return fmt.Errorf("value has bits outside mask")
	}
	// seccomp_data.args starts at byte 16. All supported ABIs are little endian.
	offset := 16 + 8*c.Index

	load := func(shift uint32) {
		if c.Op == MaskedEqual && uint32(c.Mask>>shift) != 0xffffffff {
			b.emit(unix.BPF_ALU|unix.BPF_AND|unix.BPF_K, uint32(c.Mask>>shift), 0, 0)
		}
		b.load(offset + shift/8)
	}
	lo, hi := uint32(c.Value), uint32(c.Value>>32)
	switch c.Op {
	case Equal, MaskedEqual:
		b.branch(unix.BPF_JEQ, lo, pass, fail)
	case NotEqual:
		b.branch(unix.BPF_JEQ, lo, fail, pass)
	case GreaterThan:
		b.branch(unix.BPF_JGT, lo, pass, fail)
	case LessOrEqual:
		b.branch(unix.BPF_JGT, lo, fail, pass)
	case GreaterOrEqual:
		b.branch(unix.BPF_JGE, lo, pass, fail)
	case LessThan:
		b.branch(unix.BPF_JGE, lo, fail, pass)
	case BitsSet:
		b.branch(unix.BPF_JSET, lo, pass, fail)
	case BitsNotSet:
		b.branch(unix.BPF_JSET, lo, fail, pass)
	default:
		return fmt.Errorf("invalid comparison %d", c.Op)
	}
	load(0)
	if c.Low32 || (c.Op == MaskedEqual && c.Mask>>32 == 0) || ((c.Op == BitsSet || c.Op == BitsNotSet) && hi == 0) {
		return nil
	}
	low := b.here()
	switch c.Op {
	case Equal, MaskedEqual:
		b.branch(unix.BPF_JEQ, hi, &low, fail)
	case NotEqual:
		b.branch(unix.BPF_JEQ, hi, &low, pass)
	case BitsSet:
		b.branch(unix.BPF_JSET, hi, pass, &low)
	case BitsNotSet:
		b.branch(unix.BPF_JSET, hi, fail, &low)
	default:
		gt, lt := pass, fail
		if c.Op == LessThan || c.Op == LessOrEqual {
			gt, lt = fail, pass
		}
		b.branch(unix.BPF_JEQ, hi, &low, lt)
		eq := b.here()
		b.branch(unix.BPF_JGT, hi, gt, &eq)
	}
	load(32)
	return nil
}
