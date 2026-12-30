// Package seccomp compiles ordered Linux syscall policies into classic BPF.
// A [Policy] applies the first matching [Group] or its default action.
// A group combines unconditional syscall names and alternative [Rule] values.
// Each rule requires every [Condition] to match.
//
// [Policy.Compile] targets the running binary. [Policy.CompileFor] targets
// a specified Linux ABI. Both return a nil filter on validation failure.
// Callers install the filter and handle kernel errors and thread synchronization.
package seccomp

import (
	"fmt"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

//go:generate go run ./internal/gentables

// Arch is a little-endian Linux syscall ABI. Its string is the profile key.
type Arch string

const (
	// AMD64 selects the Linux x86-64 ABI and rejects x32 calls.
	AMD64 Arch = "x86_64"
	// I386 selects the 32-bit Linux x86 ABI.
	I386 Arch = "i386"
	// ARM64 selects the Linux AArch64 ABI.
	ARM64 Arch = "aarch64"
	// ARM selects the 32-bit Linux ARM EABI.
	ARM Arch = "arm"
)

type table struct {
	audit   uint32
	numbers map[string]uint32
	names   map[uint32]string
}

func newTable(audit uint32, numbers map[string]uint32) table {
	names := make(map[uint32]string, len(numbers))
	for name, n := range numbers {
		if old, ok := names[n]; !ok || name < old {
			names[n] = name
		}
	}
	return table{audit, numbers, names}
}

var tables = map[Arch]table{
	AMD64: newTable(unix.AUDIT_ARCH_X86_64, numbersamd64),
	I386:  newTable(unix.AUDIT_ARCH_I386, numbers386),
	ARM64: newTable(unix.AUDIT_ARCH_AARCH64, numbersarm64),
	ARM:   newTable(unix.AUDIT_ARCH_ARM, numbersarm),
}

// Native returns the calling binary's ABI or an error if unsupported.
func Native() (Arch, error) {
	switch runtime.GOARCH {
	case "amd64":
		return AMD64, nil
	case "386":
		return I386, nil
	case "arm64":
		return ARM64, nil
	case "arm":
		return ARM, nil
	}
	return "", fmt.Errorf("unsupported Linux architecture %s", runtime.GOARCH)
}

// Number resolves a syscall for this ABI, accepting fstatat as an alias
// of newfstatat on ARM64. Unknown names and unsupported ABIs return false.
func (a Arch) Number(name string) (uint32, bool) {
	if a == ARM64 && name == "fstatat" {
		name = "newfstatat"
	}
	n, ok := tables[a].numbers[name]
	return n, ok
}

// Name returns the canonical name for a syscall number.
func (a Arch) Name(n uint32) (string, bool) {
	s, ok := tables[a].names[n]
	return s, ok
}

// Action describes a match or fallback. Its zero value is invalid.
type Action struct {
	code  uint32
	data  uintptr
	valid bool
}

// Allow lets the syscall proceed.
func Allow() Action { return Action{unix.SECCOMP_RET_ALLOW, 0, true} }

// Errno refuses the syscall with the target ABI's numeric Linux errno.
// Compilation rejects values outside 1 through 4095. [Policy.CompileFor]
// uses e unchanged even when the host uses a different errno numbering.
func Errno(e syscall.Errno) Action { return Action{unix.SECCOMP_RET_ERRNO, uintptr(e), true} }

// Trace delivers data to a seccomp-aware ptracer.
func Trace(data uint16) Action { return Action{unix.SECCOMP_RET_TRACE, uintptr(data), true} }

// KillProcess terminates the process.
func KillProcess() Action { return Action{unix.SECCOMP_RET_KILL_PROCESS, 0, true} }

// KillThread terminates the calling thread.
func KillThread() Action { return Action{unix.SECCOMP_RET_KILL_THREAD, 0, true} }

// Trap raises SIGSYS.
func Trap() Action { return Action{unix.SECCOMP_RET_TRAP, 0, true} }

// Log requests logging and permits the syscall.
func Log() Action { return Action{unix.SECCOMP_RET_LOG, 0, true} }

func (a Action) encode() (uint32, error) {
	if !a.valid {
		return 0, fmt.Errorf("missing action")
	}
	if a.code == unix.SECCOMP_RET_ERRNO && (a.data == 0 || a.data > 4095) {
		return 0, fmt.Errorf("invalid errno %d", a.data)
	}
	return a.code | uint32(a.data), nil
}

// Policy selects the first matching group, or Default if none match.
type Policy struct {
	Default Action
	Groups  []Group
}

// Group applies one action to any unconditional name or matching rule.
// At least one entry is required. Repeated Names are accepted but cost
// instructions. A syscall cannot occur in both Names and Rules in one group.
type Group struct {
	Action Action
	Names  []string
	Rules  []Rule
}

// Rule matches Name when every condition in All holds. All must be nonempty.
// Conditions may repeat an argument index. Separate rules are alternatives.
type Rule struct {
	Name string
	All  []Condition
}

// Op is an unsigned comparison between a raw syscall argument and Value.
type Op uint8

const (
	// Equal matches when the argument is equal to Value.
	Equal Op = iota + 1
	// NotEqual matches when the argument differs from Value.
	NotEqual
	// LessThan matches when the argument is less than Value.
	LessThan
	// LessOrEqual matches when the argument is at most Value.
	LessOrEqual
	// GreaterThan matches when the argument exceeds Value.
	GreaterThan
	// GreaterOrEqual matches when the argument is at least Value.
	GreaterOrEqual
	// BitsSet matches when the argument has any bit in Value set.
	BitsSet
	// BitsNotSet matches when the argument has none of the bits in Value set.
	BitsNotSet
	// MaskedEqual matches when the argument satisfies (argument & Mask) == Value.
	MaskedEqual
)

// Condition compares the raw 64-bit argument at Index (0..5) with Value.
// Low32 ignores the upper word and requires Value and Mask to fit in 32 bits.
// Only [MaskedEqual] accepts a nonzero Mask. Value must have no bits outside
// that mask. Pointer arguments are addresses and are never dereferenced.
type Condition struct {
	Index uint32
	Op    Op
	Value uint64
	Mask  uint64
	Low32 bool
}

// Compile targets the calling binary's ABI. It returns a nil filter on error.
func (p Policy) Compile() ([]syscall.SockFilter, error) {
	arch, err := Native()
	if err != nil {
		return nil, err
	}
	return p.CompileFor(arch)
}
