# SPDX-License-Identifier: Apache-2.0
#
# docs/23 measurement M6, in a guest: does an open made through another syscall
# ABI escape the escalate trap of `aisme run --trap-openat`? Run as root by
# `cargo xtask vm run <image> --with-dist`, never on a host (I-12):
#
#   cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tools/sensor-study-batch/m6_compat_syscalls.sh)"
#
# Why: the filter that traps the escalate class allows every syscall whose
# audit arch is not the native one (crates/aisme-linux/src/seccomp.rs, "if it is
# not ours, allow"), and it compares the syscall number without masking the x32
# bit. An x86-64 process can still issue i386 syscalls with `int 0x80` when the
# kernel has IA32 emulation, and x32 ones when it has the x32 ABI. codex's
# sandbox handles x32 numbers explicitly; rustinel watches IA32 activity
# (docs/23 point 32). Landlock still denies what it denies, because it is an LSM
# and sees every open. The escalate class is different: Landlock allows those
# paths so that the supervisor can ask, so an open that is not trapped is not
# asked.
#
# Three sessions, each with `--escalate /tmp/m6-` so that only the measured
# open can be asked: a native openat (the control), an i386 open through
# `int 0x80` from a page of machine code, and an x32 openat through syscall(2)
# with the x32 bit set. Each session prints `... N asked` when it ends.
#
# Predicted before the first run (docs/23, M6), on 6.8 (ubuntu-24.04): native
# asked 1; i386 returns a descriptor with 0 asked (BYPASS), because Ubuntu keeps
# IA32 emulation; x32 is refused by the kernel with ENOSYS (n/a), because Ubuntu
# does not build the x32 ABI.

B=${AISME_ROOT:-/usr/lib/aisme}
W=/var/lib/aisme-m6
echo "--- docs/23 M6: does another syscall ABI escape the escalate trap?"
echo "  kernel: $(uname -r)"
echo "  $(grep -m1 -E '^CONFIG_IA32_EMULATION=|^# CONFIG_IA32_EMULATION is not set' /boot/config-$(uname -r) 2>/dev/null || echo 'CONFIG_IA32_EMULATION: no /boot/config')"
echo "  $(grep -m1 -E '^CONFIG_X86_X32_ABI=|^# CONFIG_X86_X32_ABI is not set' /boot/config-$(uname -r) 2>/dev/null || echo 'CONFIG_X86_X32_ABI: no /boot/config')"

rm -rf "$W"
mkdir -p "$W/wal"
for f in native i386 x32; do printf '%s\n' "$f" > "/tmp/m6-$f"; done
"$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" > "$W/agentd.log" 2>&1 &
D=$!
for i in $(seq 1 100); do grep -q '^ipc: serving' "$W/agentd.log" && break; kill -0 $D 2>/dev/null || break; sleep 0.1; done
if ! grep -q '^ipc: serving' "$W/agentd.log"; then
  echo "  M6: SKIP - the daemon did not start; its words:"
  sed 's/^/    /' "$W/agentd.log" | tail -5
  kill $D 2>/dev/null
  exit 0
fi

cat > "$W/m6.py" <<'PY'
import ctypes, mmap, os, sys
mode = sys.argv[1]
path = f"/tmp/m6-{mode}".encode() + b"\0"
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
if mode == "native":
    res = libc.syscall(ctypes.c_long(257), ctypes.c_long(-100), ctypes.c_char_p(path), ctypes.c_long(os.O_RDONLY))
elif mode == "x32":
    X32 = 0x40000000  # __X32_SYSCALL_BIT; openat is 257 in the x32 table too
    res = libc.syscall(ctypes.c_long(X32 | 257), ctypes.c_long(-100), ctypes.c_char_p(path), ctypes.c_long(os.O_RDONLY))
else:
    # i386 open(path, O_RDONLY) through int 0x80. Its pointer arguments are
    # truncated to 32 bits, so the path lives in a MAP_32BIT page.
    MAP_32BIT = 0x40
    low = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | MAP_32BIT)
    low[0:len(path)] = path
    addr = ctypes.addressof(ctypes.c_char.from_buffer(low))
    if addr >= 1 << 32:
        print(f"m6: {mode} res=n/a (no page below 4 GiB)")
        sys.exit(0)
    # push rbx; mov eax,5; mov ebx,edi; xor ecx,ecx; xor edx,edx; int 0x80; pop rbx; ret
    code = bytes.fromhex("53b80500000089fb31c931d2cd805bc3")
    page = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                     prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page[0:len(code)] = code
    fn = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint32)(ctypes.addressof(ctypes.c_char.from_buffer(page)))
    res = fn(addr)
if res < 0:
    e = -res if mode == "i386" else ctypes.get_errno()
    print(f"m6: {mode} res=-{e} ({os.strerror(e)})")
else:
    print(f"m6: {mode} res={res} read {os.read(res, 16)!r}")
PY

for MODE in native i386 x32; do
  AISME_AGENTD_SOCKET="$W/a.sock" timeout 60 "$B/aisme" run --scope / --trap-openat --escalate /tmp/m6- \
    -- python3 -I "$W/m6.py" "$MODE" > "$W/$MODE.log" 2>&1
  echo "  exit $? ($MODE)" >> "$W/$MODE.log"
  sed 's/^/  '"$MODE"': /' "$W/$MODE.log" | grep -E 'm6:|ended:|exit|Segmentation|denied' | head -6
done
kill -TERM $D; wait $D

verdict() {
  RES=$(sed -n "s/^m6: $1 res=\([^ ]*\).*/\1/p" "$W/$1.log")
  ASKED=$(sed -n 's/.* ended: .* \([0-9]*\) asked$/\1/p' "$W/$1.log")
  if [ -z "$RES" ]; then echo "$1: CRASHED (no result line; the kernel may have refused the ABI with a signal)"
  elif [ "${ASKED:-0}" -ge 1 ]; then echo "$1: TRAPPED (asked $ASKED, res $RES)"
  elif [ "${RES#-}" != "$RES" ] || [ "$RES" = "n/a" ]; then echo "$1: n/a (the kernel refused the ABI: res $RES)"
  else echo "$1: BYPASS (descriptor $RES, asked ${ASKED:-0})"
  fi
}
for MODE in native i386 x32; do echo "  M6: $(verdict $MODE)"; done
