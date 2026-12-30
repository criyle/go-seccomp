package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteTable(t *testing.T) {
	const src = `
  SYS_SYSCALL_MASK = 0
  SYS_RESTART_SYSCALL = 0
  SYS_ARCH_SPECIFIC_SYSCALL = 244
  SYS_READ = 3
  OTHER_VALUE = 42
`
	for _, arch := range []string{"arm", "386"} {
		var out bytes.Buffer
		if n := writeTable(&out, arch, []byte(src)); n != 2 {
			t.Fatalf("%s: read %d syscall definitions", arch, n)
		}
		want := "var numbers" + arch + " = map[string]uint32{\n" + `"restart_syscall": 0,
"read": 3,
`
		if !strings.HasPrefix(out.String(), want) || strings.Contains(out.String(), "syscall_mask") || strings.Contains(out.String(), "arch_specific_syscall") {
			t.Errorf("%s: unexpected generated table:\n%s", arch, out.String())
		}
		if strings.Contains(out.String(), `"cacheflush": 983042,`) != (arch == "arm") {
			t.Errorf("%s: wrong private ARM calls", arch)
		}
	}
}
