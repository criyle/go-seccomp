# Verification and performance

Run from the module directory on Linux.

```sh
export GOWORK=off CGO_ENABLED=0
go mod verify
go mod tidy -diff
test -z "$(gofmt -l .)"
go generate .
git diff --exit-code -- tables_linux.go
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
CGO_ENABLED=1 go test -race ./...
go vet -tags 'integration libseccomp' ./...
go test -tags integration -count=1 -run '^TestKernelFilter$' -v .
go test -tags libseccomp -count=1 -run '^TestLibseccomp' .
go test -tags libseccomp -run '^$' -fuzz '^FuzzLibseccomp$' -fuzztime=30s -parallel=2 .
go test -run '^$' -fuzz '^FuzzPolicy$' -fuzztime=30s .
go test -run '^$' -fuzz '^FuzzInvalidCondition$' -fuzztime=10s .
```

The race detector requires a C compiler. Only that command enables CGO.
Check regeneration against a clean checkout or compare the generated file
with a copy of the working tree version when testing uncommitted changes.

## ABI checks

CI runs unit tests on the Go 1.26 series and the current stable series.
The kernel jobs use amd64, i386 on an x86-64 kernel with compatibility
support, and a native ARM64 runner. Cross-compile the integration tests
and run the VM tests with QEMU user-mode emulation as follows.

```sh
GOARCH=arm go test -c -tags integration -o /tmp/arm.test .
GOARCH=arm64 go test -c -tags integration -o /tmp/arm64.test .
GOARCH=arm go test -exec qemu-arm .
GOARCH=arm64 go test -exec qemu-aarch64 .
GOARCH=mips64 go test -exec qemu-mips64 -run '^TestAMD64X32Errno$' .
```

The MIPS64 test uses a compiler host where ENOSYS has a different number
and checks an AMD64 filter in the VM. MIPS64 is not a filter target.
Emulated unit tests do not verify kernel installation.

## What each suite checks

- Table tests check one-to-one name and number mappings, metadata exclusion,
  ARM private calls, the ARM64 alias and 32-bit time64 entry points. Action
  tests check match and fallback results, trace data and foreign ABIs.
- The default suite uses x/net/bpf and runs the fuzz seeds. It exercises
  every prefix length of the syscall table on each target. Each test probes
  every name, the next group and a foreign ABI. The long conjunction and
  alternative tests include failure at different argument positions.
  These cases extend the patterns in
  [Elastic's v1.6.0 tests](https://github.com/elastic/go-seccomp-bpf/blob/v1.6.0/filter_test.go).
- The integration tag runs a child process with a timeout. Only the child
  installs a filter. It requests no-new-privileges and TSYNC and checks
  another existing thread. It verifies EACCES, ENOSYS and an allowed call
  with a 4096-instruction program. Installation failures fail the test.
  Run on a host that permits seccomp and the chosen ABI.
- The libseccomp tag needs Python 3 and libseccomp.so.2 for the same ABI
  as the test binary. The test-only ctypes helper exports classic BPF.
  Both programs run in the same VM, so differences measure compiler
  decisions independently of instruction layout. The helper never loads
  policies into the kernel. Tagged tests fail if the dependency is missing.
  Use a native 64-bit Linux host for the full-width comparisons.
- Differential cases cover unsigned comparisons, masked equality, low-word
  equality, distinct errno actions, chains and long lists. They follow the
  shapes of [libseccomp long jumps](https://github.com/seccomp/libseccomp/blob/main/tests/05-sim-long_jumps.c)
  and [64-bit comparisons](https://github.com/seccomp/libseccomp/blob/main/tests/49-sim-64b_comparisons.c).
  Reference policies avoid conflicting action order, repeated argument
  indices and ABI mismatch behavior because policy semantics differ there.
- FuzzPolicy uses an independent direct evaluator for ordered groups, OR
  alternatives, repeated indices, conjunctions, widths and masks on all
  four target ABIs. FuzzInvalidCondition checks validation and nil output
  on error. Fuzz inputs never reach the kernel.

## Jump limits and optimization

Conditional jump offsets count instructions after the jump. They fit in
eight bits. Each unconditional name block contains at most 256 comparisons
and one return. The first match skips at most 255 instructions. The last
miss skips the return. The compiler builds conditional blocks backwards so the
distance to each destination is known. Alternatives for the same syscall
share dispatch within each action group. Failure continues to the next
alternative or restores the syscall number before another dispatch. Distant
destinations use a shared long jump or another copy of the action return.
The compiler rejects filters exceeding the
[4096 instruction limit](https://man7.org/linux/man-pages/man2/seccomp.2.html).

```sh
go test -run '^$' -bench '^BenchmarkDispatch$' .
go test -tags integration -run '^$' -bench '^BenchmarkKernelDispatch$' -benchtime=3x -count=3 .
```

The VM benchmark measures interpreter cost. The kernel benchmark starts
a fresh child per batch to avoid stacking filters. Each child measures
three paths separately.

| Metric | Call | Expected result with test filter |
| --- | --- | --- |
| ns/allow | getppid() | Unconditional allow |
| ns/match | getpgid(own PID) | Rule matches and returns EACCES |
| ns/miss | getpgid(0) | Rule misses and the default allows the call |

The baseline inherits the host's filters. The individual case emits one
group per name. The shared case combines 300 names in one group, followed
by a separate conditional group. The conditional-first case reverses
these two groups. Their syscall numbers are disjoint, so their decisions
are identical. On amd64 these three layouts use 613, 315 and 316
instructions respectively. The last layout needs a syscall-number reload
after an argument mismatch.

Compare the per-call metrics on the same host. The standard ns/op also
includes child startup and all three loops. Host load, kernel, JIT
configuration and inherited filters can affect results.

### Choosing policy order

The [Linux seccomp cache](https://github.com/torvalds/linux/blob/master/kernel/seccomp.c)
can skip evaluation for syscall numbers it proves always return ALLOW
across the filter chain. A syscall-number check can skip another syscall's
argument loads, so placing a conditional group first can preserve cache
eligibility for unrelated calls. A matching conditional rule can then
return early. A miss may still have to traverse the remaining groups.

Preserve first-match priority. When tuning a policy, move a conditional
group earlier only after checking for overlapping syscall numbers in
the groups it would cross on every target ABI. Consider aliases and
compare decisions before measuring the performance of the new order.
