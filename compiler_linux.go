package seccomp

import (
	"errors"
	"fmt"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxInstructions = 4096

var errTooLarge = errors.New("filter exceeds maximum of 4096 instructions")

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
	return p, nil
}

func (p *program) group(arch Arch, g Group, last bool) error {
	action, err := g.Action.encode()
	if err != nil {
		return err
	}
	if len(g.Names) == 0 && len(g.Rules) == 0 {
		return fmt.Errorf("empty group")
	}
	// Reserve the final default return. Each block of names needs one
	// return, and even a constant condition needs one instruction. Bound
	// both temporary maps and rule indices before allocating them.
	budget := maxInstructions - len(*p) - 1
	if len(g.Names) > budget {
		return errTooLarge
	}
	budget -= len(g.Names) + (len(g.Names)+255)/256
	if len(g.Rules) > budget {
		return errTooLarge
	}
	// The accumulator holds the syscall number before each dispatch.
	var unconditional map[uint32]bool
	if len(g.Rules) != 0 && len(g.Names) != 0 {
		unconditional = make(map[uint32]bool, len(g.Names))
	}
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
			if unconditional != nil {
				unconditional[nr] = true
			}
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
	remaining := budget
	for i, r := range g.Rules {
		if len(r.All) > remaining {
			return errTooLarge
		}
		remaining -= len(r.All)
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
		if err := b.alternatives(g.Rules, block.rules, &match, budget); err != nil {
			return err
		}
		entry := b.here()
		b.branch(unix.BPF_JEQ, block.nr, &entry, &next)
		if len(b.program) > budget {
			return errTooLarge
		}
	}
	slices.Reverse(b.program)
	*p = append(*p, b.program...)
	return nil
}

// Single equality tests for one argument form a membership test. A
// full-width list can also share its upper-word check when all values
// have the same upper word. Other shapes use the general rule compiler.
func equalList(rules []Rule, indices []int) bool {
	if len(indices) < 2 {
		return false
	}
	first := rules[indices[0]].All[0]
	for _, i := range indices {
		all := rules[i].All
		c := all[0]
		if len(all) != 1 || c.Op != Equal || c.Index != first.Index ||
			c.Low32 != first.Low32 || c.Value>>32 != first.Value>>32 {
			return false
		}
	}
	return true
}

func (b *reverseBuilder) alternatives(rules []Rule, indices []int, match *label, budget int) error {
	miss := b.here()
	if equalList(rules, indices) {
		// On a high-word mismatch skip the entire list. Low-word
		// mismatches continue at the next comparison with A unchanged.
		fail := miss
		for _, i := range slices.Backward(indices) {
			c := rules[i].All[0]
			if err := c.validate(); err != nil {
				return fmt.Errorf("rule %d (%s), condition 0: %w", i, rules[i].Name, err)
			}
			b.branch(unix.BPF_JEQ, uint32(c.Value), match, &miss)
			if len(b.program) > budget {
				return errTooLarge
			}
			miss = b.here()
		}
		first := rules[indices[0]].All[0]
		offset := 16 + 8*first.Index
		b.load(offset)
		if !first.Low32 {
			low := b.here()
			b.branch(unix.BPF_JEQ, uint32(first.Value>>32), &low, &fail)
			b.load(offset + 4)
		}
		return nil
	}
	for _, i := range slices.Backward(indices) {
		r := rules[i]
		pass := match
		for j, c := range slices.Backward(r.All) {
			if err := b.condition(c, pass, &miss); err != nil {
				return fmt.Errorf("rule %d (%s), condition %d: %w", i, r.Name, j, err)
			}
			// Long branches can insert extra jumps or returns.
			if len(b.program) > budget {
				return errTooLarge
			}
			entry := b.here()
			pass = &entry
		}
		miss = *pass
	}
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
		b.jumpTo(dst)
		dst.pc = len(b.program)
	}
}

func (b *reverseBuilder) jumpTo(dst *label) {
	if dst.ret {
		b.ret(b.action)
	} else {
		b.jump(unix.BPF_JA, uint32(len(b.program)-dst.pc), 0, 0)
	}
}

func (c Condition) validate() error {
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
	return nil
}

func (b *reverseBuilder) condition(c Condition, pass, fail *label) error {
	if err := c.validate(); err != nil {
		return err
	}
	// seccomp_data.args starts at byte 16. All supported ABIs are little endian.
	offset := 16 + 8*c.Index

	// A masked-out word cannot affect the decision. For a high-only
	// mask, reuse the single-word path at the high word's offset.
	if c.Op == MaskedEqual || c.Op == BitsSet || c.Op == BitsNotSet {
		mask := c.Value
		if c.Op == MaskedEqual {
			mask = c.Mask
		}
		if mask == 0 {
			dst := pass
			if c.Op == BitsSet {
				dst = fail
			}
			b.jumpTo(dst)
			return nil
		}
		if uint32(mask) == 0 {
			offset += 4
			c.Value >>= 32
			c.Mask >>= 32
		}
	}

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
