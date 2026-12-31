package seccomp

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestSyscallTables(t *testing.T) {
	for arch, table := range tables {
		for name, nr := range table.numbers {
			// Keep aliases in Number so the generated table stays one-to-one.
			if back, ok := arch.Name(nr); !ok || back != name {
				t.Errorf("%s: %s -> %d -> %q", arch, name, nr, back)
			}
		}
		for _, name := range []string{"syscall_mask", "arch_specific_syscall"} {
			if nr, ok := arch.Number(name); ok {
				t.Errorf("%s: resolved metadata %q as syscall %d", arch, name, nr)
			}
		}
	}
	if nr, ok := ARM.Number("restart_syscall"); !ok || nr != 0 {
		t.Fatalf("ARM restart_syscall = %d, %v", nr, ok)
	}
	if nr, ok := ARM64.Number("fstatat"); !ok || nr != 79 {
		t.Fatalf("ARM64 fstatat = %d, %v", nr, ok)
	}
}

func TestTime64Tables(t *testing.T) {
	// Linux reserves 415. These separate entry points are for 32-bit ABIs.
	calls := map[uint32]string{
		403: "clock_gettime64", 404: "clock_settime64", 405: "clock_adjtime64",
		406: "clock_getres_time64", 407: "clock_nanosleep_time64", 408: "timer_gettime64",
		409: "timer_settime64", 410: "timerfd_gettime64", 411: "timerfd_settime64",
		412: "utimensat_time64", 413: "pselect6_time64", 414: "ppoll_time64",
		416: "io_pgetevents_time64", 417: "recvmmsg_time64", 418: "mq_timedsend_time64",
		419: "mq_timedreceive_time64", 420: "semtimedop_time64", 421: "rt_sigtimedwait_time64",
		422: "futex_time64", 423: "sched_rr_get_interval_time64",
	}
	for _, arch := range []Arch{I386, ARM, AMD64, ARM64} {
		want := arch == I386 || arch == ARM
		for nr, name := range calls {
			if got, ok := arch.Number(name); ok != want || (ok && got != nr) {
				t.Errorf("%s %s = %d, %v", arch, name, got, ok)
			}
		}
	}
}

func TestAMD64X32Errno(t *testing.T) {
	// The host's ENOSYS differs on MIPS. Use the target's numeric ABI here.
	for _, action := range []Action{Allow(), KillProcess()} {
		vm := compileVM(t, Policy{Default: action}, AMD64)
		if got := run(t, vm, AMD64, 1<<30); got != unix.SECCOMP_RET_ERRNO|38 {
			t.Fatalf("default %v: AMD64 x32 return = %#x, want errno 38", action, got)
		}
	}
}

func TestActionEncoding(t *testing.T) {
	for _, tc := range []struct {
		action Action
		want   uint32
	}{
		{Allow(), unix.SECCOMP_RET_ALLOW}, {KillThread(), unix.SECCOMP_RET_KILL_THREAD},
		{KillProcess(), unix.SECCOMP_RET_KILL_PROCESS}, {Trap(), unix.SECCOMP_RET_TRAP},
		{Log(), unix.SECCOMP_RET_LOG}, {Trace(0xffff), unix.SECCOMP_RET_TRACE | 0xffff},
		{Errno(4095), unix.SECCOMP_RET_ERRNO | 4095},
	} {
		for arch := range tables {
			// Exercise each action as a default and as a match, with
			// distinguishable outcomes for read and write.
			fallback := Allow()
			if tc.action == fallback {
				fallback = Trap()
			}
			read, _ := arch.Number("read")
			write, _ := arch.Number("write")
			policy := Policy{Default: fallback, Groups: []Group{{Action: tc.action, Names: []string{"read"}}}}
			if got := run(t, compileVM(t, policy, arch), arch, read); got != tc.want {
				t.Errorf("%s match = %#x, want %#x", arch, got, tc.want)
			}
			policy.Default, policy.Groups[0].Action = tc.action, fallback
			vm := compileVM(t, policy, arch)
			if got := run(t, vm, arch, write); got != tc.want {
				t.Errorf("%s default = %#x, want %#x", arch, got, tc.want)
			}
			for foreign := range tables {
				if foreign != arch && run(t, vm, foreign, write) != unix.SECCOMP_RET_KILL_PROCESS {
					t.Fatalf("%s accepted %s", arch, foreign)
				}
			}
		}
	}
}
