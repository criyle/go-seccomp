//go:build integration

package seccomp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the disposable test binary installs a filter. A separate helper
// thread checks that TSYNC applied the policy to an existing thread.
func TestKernelFilter(t *testing.T) {
	if os.Getenv("GO_SECCOMP_KERNEL_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKernelFilter$", "-test.v")
		cmd.Env = append(os.Environ(), "GO_SECCOMP_KERNEL_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kernel helper: %v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
	runtime.LockOSThread()
	pid := uintptr(os.Getpid())
	before, _, err := unix.RawSyscall(unix.SYS_GETPGID, pid, 0, 0)
	if err != 0 {
		t.Fatal(err)
	}
	ready, start := make(chan struct{}), make(chan struct{})
	result := make(chan syscall.Errno, 1)
	go func() {
		runtime.LockOSThread()
		close(ready)
		<-start
		_, _, errno := unix.RawSyscall(unix.SYS_GETPGID, 0, 0, 0)
		result <- errno
	}()
	<-ready
	// The first comparison fails for pid, crossing >255 instructions.
	all := make([]Condition, 100)
	for i := range all {
		all[i] = Condition{Op: Equal, Value: 0}
	}
	// Exercise a constant and a high-word-only condition in the kernel.
	// Both hold for the zero argument used by the matching calls.
	all[1] = Condition{Op: BitsNotSet}
	all[2] = Condition{Op: MaskedEqual, Mask: 3 << 32}
	a, e := Native()
	if e != nil {
		t.Fatal(e)
	}
	names := slices.DeleteFunc(sortedNames(a), func(name string) bool { return name == "getpgid" || name == "getppid" })
	policy := Policy{Default: Allow(), Groups: []Group{
		{Action: Allow(), Names: names[:300]},
		{Action: Errno(syscall.EACCES), Rules: []Rule{{Name: "getpgid", All: all}}},
		{Action: Errno(syscall.ENOSYS), Names: []string{"getppid"}},
	}}
	// Fill the rest with harmless allow groups so that the kernel
	// validates the maximum legal program, including the last return.
	f, errCompile := policy.Compile()
	if errCompile != nil {
		t.Fatal(errCompile)
	}
	remaining := 4096 - len(f)
	if remaining%2 != 0 {
		policy.Groups = append(policy.Groups, Group{Action: Allow(), Names: []string{"read", "write"}})
		remaining -= 3
	}
	for range remaining / 2 {
		policy.Groups = append(policy.Groups, Group{Action: Allow(), Names: []string{"read"}})
	}
	if n := install(t, policy); n != 4096 {
		t.Fatalf("unexpected length %d", n)
	}
	close(start)
	if errno := <-result; errno != syscall.EACCES {
		t.Fatalf("other thread: %v", errno)
	}
	if _, _, errno := unix.RawSyscall(unix.SYS_GETPGID, 0, 0, 0); errno != syscall.EACCES {
		t.Fatalf("match: %v", errno)
	}
	if got, _, errno := unix.RawSyscall(unix.SYS_GETPGID, pid, 0, 0); errno != 0 || got != before {
		t.Fatalf("fallback: %d %v", got, errno)
	}
	if _, _, errno := unix.RawSyscall(unix.SYS_GETPPID, 0, 0, 0); errno != syscall.ENOSYS {
		t.Fatalf("later group: %v", errno)
	}
}

func install(t testing.TB, policy Policy) int {
	t.Helper()
	f, e := policy.Compile()
	if e != nil {
		t.Fatal(e)
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: (*unix.SockFilter)(unsafe.Pointer(&f[0]))}
	if e := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); e != nil {
		t.Fatal(e)
	}
	r, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 || r != 0 {
		t.Fatalf("seccomp TSYNC returned %d, errno %v", r, errno)
	}
	return len(f)
}

// The child times only raw syscalls, excluding compilation and startup.
// Each batch gets a new process so filters never stack across samples.
func BenchmarkKernelDispatch(b *testing.B) {
	for _, mode := range []string{"baseline", "individual", "shared", "conditional-first"} {
		b.Run(mode, func(b *testing.B) {
			var allow, miss, match, insns int64
			for b.Loop() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKernelSample$")
				cmd.Env = append(os.Environ(), "GO_SECCOMP_SAMPLE="+mode)
				out, err := cmd.CombinedOutput()
				cancel()
				if err != nil {
					b.Fatalf("%v: %s", err, out)
				}
				var x, y, z, n int64
				if _, err := fmt.Sscan(string(out), &x, &y, &z, &n); err != nil {
					b.Fatalf("%v: %s", err, out)
				}
				allow += x
				miss += y
				match += z
				insns += n
			}
			b.ReportMetric(float64(insns)/float64(b.N), "insns")
			b.ReportMetric(float64(allow)/float64(b.N*sampleCalls), "ns/allow")
			b.ReportMetric(float64(miss)/float64(b.N*sampleCalls), "ns/miss")
			b.ReportMetric(float64(match)/float64(b.N*sampleCalls), "ns/match")
		})
	}
}

const sampleCalls = 200000

func TestKernelSample(t *testing.T) {
	mode := os.Getenv("GO_SECCOMP_SAMPLE")
	if mode == "" {
		t.Skip("benchmark helper")
	}
	runtime.LockOSThread()
	a, err := Native()
	if err != nil {
		t.Fatal(err)
	}
	names := slices.DeleteFunc(sortedNames(a), func(name string) bool { return name == "getpgid" || name == "getppid" })[:299]
	names = append(names, "getppid")
	pid := uintptr(os.Getpid())
	p := Policy{Default: Allow()}
	switch mode {
	case "individual":
		for _, name := range names {
			p.Groups = append(p.Groups, Group{Action: Allow(), Names: []string{name}})
		}
	case "shared", "conditional-first":
		p.Groups = []Group{{Action: Allow(), Names: names}}
	case "baseline":
	default:
		t.Fatal("unknown benchmark mode")
	}
	count := 0
	if mode != "baseline" {
		p.Groups = append(p.Groups, Group{Action: Errno(syscall.EACCES), Rules: []Rule{{Name: "getpgid", All: []Condition{{Op: Equal, Value: uint64(pid)}}}}})
		// These groups cover disjoint syscall numbers. Only vary their order.
		if mode == "conditional-first" {
			slices.Reverse(p.Groups)
		}
		count = install(t, p)
	}
	sample := func(nr, arg uintptr, want syscall.Errno) int64 {
		start := time.Now()
		for range sampleCalls {
			if _, _, errno := unix.RawSyscall(nr, arg, 0, 0); errno != want {
				t.Fatalf("syscall %d(%d): got %v, want %v", nr, arg, errno, want)
			}
		}
		return time.Since(start).Nanoseconds()
	}
	// The baseline has no rule, so use our own PID for a valid getpgid.
	var want syscall.Errno
	if mode != "baseline" {
		want = syscall.EACCES
	}
	fmt.Println(sample(unix.SYS_GETPPID, 0, 0), sample(unix.SYS_GETPGID, 0, 0), sample(unix.SYS_GETPGID, pid, want), count)
}
