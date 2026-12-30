# Compiler TODO

- [ ] Benchmark balanced syscall dispatch against linear dispatch for
  large groups. Compare instruction count, worst-case comparisons and
  kernel timings for matches and misses. Include the 255-instruction
  conditional jump boundary and the 4096-instruction program limit.
- [ ] Evaluate placing conditional rules before unconditional names within
  a group. Preserve first-match semantics across groups and verify decisions
  with the independent evaluator on all supported ABIs.
- [ ] Bound compiler memory use for oversized policies. Return a nil filter
  and a useful error as soon as the instruction limit is unavoidable.
- [ ] Check generated syscall tables against an independent source for
  each supported ABI, accounting for aliases and private ARM calls.
