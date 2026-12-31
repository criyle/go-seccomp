# go-seccomp

[![Go Reference](https://pkg.go.dev/badge/github.com/criyle/go-seccomp.svg)](https://pkg.go.dev/github.com/criyle/go-seccomp)
[![Latest version](https://img.shields.io/github/v/tag/criyle/go-seccomp?sort=semver&label=version)](https://github.com/criyle/go-seccomp/tags)
[![Tests](https://github.com/criyle/go-seccomp/actions/workflows/test.yml/badge.svg)](https://github.com/criyle/go-seccomp/actions/workflows/test.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/criyle/go-seccomp)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Compile ordered Linux syscall policies into classic BPF in pure Go.
The library resolves syscall names, validates rules and returns a filter
for one Linux ABI. Callers install the filter.

The module targets Go 1.26+. Its only runtime module dependency is
`golang.org/x/sys`. Tests use `golang.org/x/net/bpf` as an independent VM.
The compiler needs neither CGO nor libseccomp.

## Public API

Import `github.com/criyle/go-seccomp` as `sc` and the standard library
package `syscall`. This example illustrates policy semantics and omits
the other calls a real program needs.

```go
policy := sc.Policy{
    Default: sc.Errno(syscall.EPERM),
    Groups: []sc.Group{
        {Action: sc.Errno(syscall.ENOSYS), Names: []string{"copy_file_range"}},
        {Action: sc.Errno(syscall.EINVAL), Names: []string{"sendfile", "splice"}},
        {Action: sc.Allow(), Names: []string{"read", "write"}},
        {Action: sc.Trace(0), Names: []string{"execve", "openat"}},
        {Action: sc.Allow(), Rules: []sc.Rule{
            {Name: "socket", All: []sc.Condition{
                {Index: 0, Op: sc.Equal, Value: syscall.AF_UNIX},
            }},
            {Name: "socket", All: []sc.Condition{
                {Index: 0, Op: sc.Equal, Value: syscall.AF_INET},
                {Index: 1, Op: sc.MaskedEqual, Mask: 0xf, Value: syscall.SOCK_STREAM},
            }},
        }},
    },
}
filter, err := policy.Compile()
```

Check the error before passing the filter to the installer. The result is
`[]syscall.SockFilter`. Compilation never installs filters. Callers own
thread synchronization, privilege handling and process lifecycle.
See the [executable examples](example_linux_test.go).

### Decisions

- The first matching group wins. Use separate groups for exceptions before a
  broader rule. A policy with no groups returns its explicit default on the target ABI.
- A group matches **any** name in `Names` or **any** rule in `Rules`.
  A rule matches its named syscall when **all** conditions in `All` hold.
  Repeated argument indices are allowed. Empty groups, empty conjunctions
  and combining a conditional and unconditional match for the same syscall
  within a group are errors. Repeated unconditional names are accepted
  and consume additional instructions.
- To allow several values of one argument, put separate `Equal` rules for
  the same syscall in one group. If each rule tests only that argument
  with the same width and upper word, the compiler loads each word once.
  It preserves the order of groups and never combines distinct actions.
- Actions are `Allow()`, `Errno(syscall.Errno)`, `Trace(uint16)`, `Trap()`,
  `Log()`, `KillThread()` and `KillProcess()`. The default takes the same
  actions. Validation happens during compilation. Missing actions and
  errno values outside 1–4095 produce an error and a nil filter.
  Trace data goes to the ptracer. Log permits the call.
- Arguments 0–5 are unsigned 64-bit values by default. Set `Low32: true`
  for a 32-bit comparison that ignores the high word. This differs from
  requiring the high word to be zero, which uses a separate full-width
  `LessOrEqual` comparison against `0xffffffff`.
- Comparisons are `Equal`, `NotEqual`, `LessThan`, `LessOrEqual`,
  `GreaterThan`, `GreaterOrEqual`, `BitsSet` (any bit in Value),
  `BitsNotSet` (none) and `MaskedEqual` ((argument & Mask) == Value).
  Only masked equality accepts a nonzero Mask. It requires
  `Value &^ Mask == 0`. Operands must fit the comparison width.

### Architectures

`Native()` returns the running binary's ABI. `CompileFor(arch)` targets
one explicit ABI. `arch.Number(name)` and `arch.Name(nr)` return a value
and a presence flag. Unsupported names are compilation errors.
When compiling for another ABI, supply errno numbers and argument constants
for the **target**. The compiler preserves user-supplied numeric values.

| Constant | Profile key | GOARCH |
| --- | --- | --- |
| AMD64 | x86_64 | amd64 |
| I386 | i386 | 386 |
| ARM64 | aarch64 | arm64 |
| ARM | arm | arm |

ARM64 accepts `fstatat` as an alias of `newfstatat`. The separate time64
entry points belong to I386 and ARM. A binary running in 32-bit compatibility
mode needs a filter targeting its own ABI.

### Kernel and policy limits

- Target Linux 5.4 or later with seccomp filtering enabled. Older kernels
  have additional x86 ABI behavior described in
  [seccomp(2)](https://man7.org/linux/man-pages/man2/seccomp.2.html).
  The filter returns kill-process for a foreign audit architecture even
  when the default is allow. AMD64 rejects the x32 bit with ENOSYS
  before evaluating the policy, even with a kill-process default.
- A name identifies one syscall number. The compiler does not expand
  multiplexed calls such as i386 `socketcall` into individual operations.
  Review the entry points used by your target runtime.
- Conditions compare raw argument words. Choose widths according to the
  syscall ABI. A pointer comparison tests the address only. Filters
  cannot inspect pointed-to paths or buffers.
- Compilation reserves room for the final return and rejects oversized
  groups as soon as they exceed the 4096-instruction budget. It does not probe
  kernel support for [actions](https://docs.kernel.org/userspace-api/seccomp_filter.html)
  or check the cumulative limit for stacked filters. Verify installation
  and thread synchronization before starting the workload.

### Development

```sh
export GOWORK=off CGO_ENABLED=0
go test ./...
go vet ./...
go generate .
```

Regenerate using the pinned x/sys module and review the resulting diff
before accepting table changes. Generated syscall names and numbers come
from x/sys/unix (see [license](X-SYS-LICENSE)) with ARM private calls added
by the generator. The compiler contains no Elastic dependency.

See [testing and performance](TESTING.md) for the kernel, fuzz, differential
and benchmark commands. Normal builds and tests do not require Python or
libseccomp. The optional reference suite also runs with CGO disabled.
See the [compiler TODO](TODO.md) for planned work.

## Security

See [private reporting instructions](SECURITY.md).

## License

[MIT](LICENSE). The generated syscall tables retain the [x/sys license](X-SYS-LICENSE).
