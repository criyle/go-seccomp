package seccomp_test

import (
	"fmt"
	"syscall"

	sc "github.com/criyle/go-seccomp"
)

func ExamplePolicy_Compile() {
	p := sc.Policy{
		Default: sc.Errno(syscall.EPERM),
		Groups: []sc.Group{
			{Action: sc.Errno(syscall.ENOSYS), Names: []string{"copy_file_range"}},
			{Action: sc.Errno(syscall.EINVAL), Names: []string{"sendfile", "splice"}},
			{Action: sc.Allow(), Names: []string{"read", "write"}, Rules: []sc.Rule{
				{Name: "socket", All: []sc.Condition{{Index: 0, Op: sc.Equal, Value: syscall.AF_UNIX}}},
				{Name: "socket", All: []sc.Condition{{Index: 0, Op: sc.Equal, Value: syscall.AF_INET}}},
			}},
		},
	}
	filter, err := p.Compile()
	fmt.Println(len(filter) > 0, err)
	// Output: true <nil>
}

func ExamplePolicy_CompileFor() {
	p := sc.Policy{Default: sc.KillProcess(), Groups: []sc.Group{
		{Action: sc.Allow(), Names: []string{"read", "write"}},
		{Action: sc.Trace(0), Names: []string{"execve", "openat"}},
	}}
	filter, err := p.CompileFor(sc.ARM64)
	fmt.Println(len(filter) > 0, err)
	// Output: true <nil>
}
