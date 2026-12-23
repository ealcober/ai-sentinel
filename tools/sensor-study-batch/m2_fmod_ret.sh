# SPDX-License-Identifier: Apache-2.0
#
# docs/23 measurement M2, in a guest: can an fmod_ret program on
# security_file_open deny an open on a kernel whose active LSM list lacks `bpf`?
# Run as root by `cargo xtask vm run <image>`, never on a host (I-12). It needs
# no AISME binary:
#
#   cargo xtask vm run ubuntu-24.04 -- "$(cat tools/sensor-study-batch/m2_fmod_ret.sh)"
#
# Why: L3 denies in the kernel through BPF-LSM, which needs `lsm=...,bpf` on the
# command line and a reboot (H-16). tetragon documents that `security_`
# functions can be overridden with fmod_ret from 5.7 (docs/23 point 12). If that
# works without `bpf` in the active LSM list, L2 gains a kernel-resolved,
# TOCTOU-free deny with no reboot, and the tier model changes through an ADR.
#
# Nothing is compiled. The program is 16 hand-assembled instructions: it reads
# the current command name and returns -EACCES when it is exactly "m2-target",
# so only a copy of cat with that name is refused, and every other open on the
# guest is untouched. Its attach target is found by name in the kernel's own
# BTF, and it is loaded and attached with the raw bpf(2) syscall, so the result
# does not depend on which bpftool a distribution ships (debian-11's cannot be
# installed any more; xtask/src/vm.rs, the bpftool step).
#
# Predicted before the first run (docs/23, M2): on 5.4 (ubuntu-20.04) REFUSED at
# load, since BPF_PROG_TYPE_TRACING with BPF_MODIFY_RETURN arrived in 5.5 and
# 5.7; on 5.10 (debian-11) and 6.8 (ubuntu-24.04), both CONFIG_BPF_LSM=y with
# `bpf` absent from the active list, unknown: the outcome is the measurement.
#
# The script prints its own verdict. The attached program is held by a file
# descriptor of this script's Python process and is gone when it exits; a final
# open of the target checks that it is.

echo "--- docs/23 M2: fmod_ret on security_file_open, without bpf in the active LSM list"
echo "  kernel: $(uname -r)"
echo "  lsm: $(cat /sys/kernel/security/lsm 2>/dev/null || echo unreadable)"
echo "  $(grep -m1 -E '^CONFIG_BPF_LSM=|^# CONFIG_BPF_LSM is not set' /boot/config-$(uname -r) 2>/dev/null || echo 'CONFIG_BPF_LSM: no /boot/config')"
cp /bin/cat /tmp/m2-target

cat > /tmp/m2.py <<'PY'
import ctypes, os, struct, subprocess, sys

def run(argv):
    p = subprocess.run(argv, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip().splitlines()[-1:] or [""]

def opens(label):
    rc_t, out_t = run(["/tmp/m2-target", "/etc/hostname"])
    rc_c, out_c = run(["cat", "/etc/hostname"])
    print(f"m2: {label}: m2-target rc={rc_t} ({out_t[0]}) · cat rc={rc_c}")
    return rc_t, rc_c

before = opens("before load")

# The attach target's type id, from the kernel's BTF (Documentation/bpf/btf.rst).
data = open("/sys/kernel/btf/vmlinux", "rb").read()
_magic, _ver, _flags, hdr_len, type_off, type_len, str_off, _str_len = struct.unpack_from("<HBBIIIII", data, 0)
types, strs = hdr_len + type_off, hdr_len + str_off
def name(off):
    return data[strs + off:data.index(b"\0", strs + off)]
i, tid, target = types, 1, None
# Trailing bytes after the 12-byte header, by kind: fixed, or per vlen entry.
FIXED = {1: 4, 3: 12, 14: 4, 17: 4}
PER = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12, 19: 12}
while i < types + type_len:
    name_off, info, _size = struct.unpack_from("<III", data, i)
    i += 12
    kind, vlen = (info >> 24) & 0x1F, info & 0xFFFF
    if kind == 12 and target is None and name(name_off) == b"security_file_open":
        target = tid
    i += FIXED.get(kind, 0) + PER.get(kind, 0) * vlen
    tid += 1
if target is None:
    print("m2: verdict REFUSED - security_file_open is not a FUNC in this kernel's BTF")
    sys.exit(0)
print(f"m2: security_file_open is BTF type {target}")

def insn(code, dst=0, src=0, off=0, imm=0):
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)
lo, hi = struct.unpack("<ii", b"m2-targe")
prog = b"".join([
    insn(0x7A, 10, 0, -16, 0),     # *(u64 *)(r10 - 16) = 0
    insn(0x7A, 10, 0, -8, 0),      # *(u64 *)(r10 - 8) = 0
    insn(0xBF, 1, 10),             # r1 = r10
    insn(0x07, 1, 0, 0, -16),      # r1 += -16
    insn(0xB7, 2, 0, 0, 16),       # r2 = 16
    insn(0x85, 0, 0, 0, 16),       # call bpf_get_current_comm
    insn(0x79, 1, 10, -16),        # r1 = *(u64 *)(r10 - 16)
    insn(0x18, 2, 0, 0, lo),       # r2 = "m2-targe" (ld_imm64, two slots)
    insn(0x00, 0, 0, 0, hi),
    insn(0x5D, 1, 2, 4),           # if r1 != r2 goto out
    insn(0x69, 1, 10, -8),         # r1 = *(u16 *)(r10 - 8)
    insn(0x55, 1, 0, 2, 0x0074),   # if r1 != "t\0" goto out
    insn(0xB7, 0, 0, 0, -13),      # r0 = -EACCES
    insn(0x95),                    # exit
    insn(0xB7, 0, 0, 0, 0),        # out: r0 = 0, call the function
    insn(0x95),                    # exit
])

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SYS_BPF, BPF_PROG_LOAD, BPF_RAW_TRACEPOINT_OPEN = 321, 5, 17
BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN = 26, 26
insns = ctypes.create_string_buffer(prog, len(prog))
license = ctypes.create_string_buffer(b"GPL")
log = ctypes.create_string_buffer(1 << 16)
attr = ctypes.create_string_buffer(128)  # union bpf_attr, the BPF_PROG_LOAD member
struct.pack_into("<IIQQIIQ", attr, 0, BPF_PROG_TYPE_TRACING, len(prog) // 8,
                 ctypes.addressof(insns), ctypes.addressof(license), 1, len(log),
                 ctypes.addressof(log))
struct.pack_into("<16s", attr, 48, b"m2_fmod_ret")
struct.pack_into("<I", attr, 68, BPF_MODIFY_RETURN)
struct.pack_into("<I", attr, 108, target)
fd = libc.syscall(ctypes.c_long(SYS_BPF), ctypes.c_long(BPF_PROG_LOAD), attr, ctypes.c_long(128))
if fd < 0:
    e = ctypes.get_errno()
    tail = [l for l in log.value.decode(errors="replace").splitlines() if l.strip()][-3:]
    print(f"m2: verdict REFUSED at load - errno {e} ({os.strerror(e)}); verifier: {' | '.join(tail) or '(empty)'}")
    sys.exit(0)
print("m2: loaded")
attach = ctypes.create_string_buffer(16)
struct.pack_into("<QI", attach, 0, 0, fd)
link = libc.syscall(ctypes.c_long(SYS_BPF), ctypes.c_long(BPF_RAW_TRACEPOINT_OPEN), attach, ctypes.c_long(16))
if link < 0:
    e = ctypes.get_errno()
    print(f"m2: verdict REFUSED at attach - errno {e} ({os.strerror(e)})")
    sys.exit(0)
print("m2: attached")
during = opens("attached")
os.close(link)
os.close(fd)
after = opens("detached")

if before != (0, 0) or after != (0, 0):
    print("m2: verdict INCONCLUSIVE - the target or cat failed without the program; see the lines above")
elif during == (0, 0):
    print("m2: verdict LOADS, DOES NOT DENY - attached, and m2-target still read the file")
elif during[0] != 0 and during[1] == 0:
    print("m2: verdict DENIES - m2-target was refused while attached, cat was not, and both read again once detached")
else:
    print(f"m2: verdict INCONCLUSIVE - attached, m2-target rc={during[0]}, cat rc={during[1]}")
PY

python3 -I /tmp/m2.py 2>&1 | sed 's/^/  /'
