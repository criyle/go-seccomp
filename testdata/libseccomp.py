"""Optional reference compiler. Export native cBPF without installing it."""
import ctypes as c
import json
import sys
import tempfile


class Comparison(c.Structure):
    _fields_ = [("arg", c.c_uint), ("op", c.c_int),
                ("a", c.c_uint64), ("b", c.c_uint64)]


lib = c.CDLL("libseccomp.so.2")
lib.seccomp_init.argtypes = [c.c_uint32]
lib.seccomp_init.restype = c.c_void_p
lib.seccomp_release.argtypes = [c.c_void_p]
lib.seccomp_release.restype = None
lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
lib.seccomp_rule_add_array.argtypes = [c.c_void_p, c.c_uint32, c.c_int,
                                       c.c_uint, c.POINTER(Comparison)]
lib.seccomp_export_bpf.argtypes = [c.c_void_p, c.c_int]
ops = {"ne": 1, "lt": 2, "le": 3, "eq": 4, "ge": 5, "gt": 6, "masked": 7}


def check(rc):
    if rc < 0:
        raise OSError(-rc, "libseccomp")


policy = json.load(sys.stdin)
lib.seccomp_arch_native.restype = c.c_uint32
if policy["arch"] != lib.seccomp_arch_native():
    raise RuntimeError("Python and Go must use the same Linux ABI")

ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
if not ctx:
    raise RuntimeError("seccomp_init")
try:
    for rule in policy["rules"]:
        nr = lib.seccomp_syscall_resolve_name(rule["Name"].encode())
        if nr == -1:
            raise ValueError(rule["Name"])
        args = [Comparison(arg, ops[op], a, b) for arg, op, a, b in rule["Args"]]
        check(lib.seccomp_rule_add_array(ctx, 0x50000 | rule["Errno"], nr,
                                         len(args), (Comparison * len(args))(*args)))
    with tempfile.TemporaryFile() as output:
        check(lib.seccomp_export_bpf(ctx, output.fileno()))
        output.seek(0)
        sys.stdout.buffer.write(output.read())
finally:
    lib.seccomp_release(ctx)
