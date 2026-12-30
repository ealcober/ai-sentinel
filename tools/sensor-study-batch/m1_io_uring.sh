# SPDX-License-Identifier: Apache-2.0
#
# docs/23 measurement M1, in a guest: does a file opened through io_uring reach
# the sensor? Run as root by `cargo xtask vm run <image> --with-dist`, never on a
# host (I-12):
#
#   cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tools/sensor-study-batch/m1_io_uring.sh)"
#
# Why: the sensor observes files at the openat/openat2 syscall tracepoints
# (F3.OB.03). An io_uring IORING_OP_OPENAT opens a file without entering the
# openat syscall, which is why kunai probes io_uring submission instead
# (docs/23 point 1). If the sensor records nothing for it, a session can read a
# file the record never shows.
#
# The session process opens two files that exist before the session starts, so
# their creation is not inside it: /tmp/m1-control through os.open (the openat
# syscall, the control) and /tmp/m1-uring through one io_uring submission. The
# io_uring half is raw syscalls from Python's standard library (ctypes, mmap),
# because liburing is not in a cloud image and nothing is compiled here.
#
# Predicted before the first run (docs/23, M1), on 6.8: io_uring_setup succeeds
# inside `aisme run`; the io_uring open returns a descriptor (res >= 0); the WAL
# holds at least 1 event for /tmp/m1-control and 0 for /tmp/m1-uring, so the
# verdict is GAP.
#
# The script decides and prints its own verdict, as the guest scenarios do: a
# check that leaves the comparison to a person is the one that prints PASS while
# measuring nothing.

B=${AISME_ROOT:-/usr/lib/aisme}
W=/var/lib/aisme-m1
echo "--- docs/23 M1: does an io_uring open reach the sensor?"
echo "  kernel: $(uname -r)"
# 0 allows io_uring for everyone, 1 only for a group, 2 for nobody (6.6+).
echo "  io_uring_disabled: $(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo 'absent (kernel < 6.6)')"

rm -rf "$W"
mkdir -p "$W/wal"
printf 'control\n' > /tmp/m1-control
printf 'uring\n' > /tmp/m1-uring
"$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" --sensor > "$W/agentd.log" 2>&1 &
D=$!
# Ready is the daemon's own line, never the socket file (docs/22 point 7).
for i in $(seq 1 100); do grep -q '^ipc: serving' "$W/agentd.log" && break; kill -0 $D 2>/dev/null || break; sleep 0.1; done
if ! grep -q '^ipc: serving' "$W/agentd.log"; then
  echo "  M1: SKIP - the daemon did not start with --sensor; its words:"
  sed 's/^/    /' "$W/agentd.log" | tail -5
  kill $D 2>/dev/null
  exit 0
fi
grep -m1 '^sensor:' "$W/agentd.log" | sed 's/^/  /'

cat > "$W/m1.py" <<'PY'
# One IORING_OP_OPENAT, from the io_uring ABI in include/uapi/linux/io_uring.h.
import ctypes, mmap, os, struct, sys

fd = os.open("/tmp/m1-control", os.O_RDONLY)
os.close(fd)
print("m1: control opened through openat")

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SYS_IO_URING_SETUP, SYS_IO_URING_ENTER = 425, 426  # x86_64

params = ctypes.create_string_buffer(120)  # struct io_uring_params
ring = libc.syscall(ctypes.c_long(SYS_IO_URING_SETUP), ctypes.c_long(4), params)
if ring < 0:
    e = ctypes.get_errno()
    print(f"m1: io_uring unavailable: io_uring_setup errno {e} ({os.strerror(e)})")
    sys.exit(0)
raw = params.raw
sq_entries, cq_entries, _flags, _cpu, _idle, features = struct.unpack_from("<6I", raw, 0)
# io_sqring_offsets at 40: head tail ring_mask ring_entries flags dropped array
sq_head, sq_tail, sq_mask, _, _, _, sq_array = struct.unpack_from("<7I", raw, 40)
# io_cqring_offsets at 80: head tail ring_mask ring_entries overflow cqes
cq_head, _cq_tail, cq_mask, _, _, cq_cqes = struct.unpack_from("<6I", raw, 80)
sq_size = sq_array + sq_entries * 4
cq_size = cq_cqes + cq_entries * 16
single = features & 1  # IORING_FEAT_SINGLE_MMAP
if single:
    sq_size = cq_size = max(sq_size, cq_size)
rw = mmap.PROT_READ | mmap.PROT_WRITE
sqr = mmap.mmap(ring, sq_size, mmap.MAP_SHARED, rw, offset=0)
cqr = sqr if single else mmap.mmap(ring, cq_size, mmap.MAP_SHARED, rw, offset=0x8000000)
sqes = mmap.mmap(ring, sq_entries * 64, mmap.MAP_SHARED, rw, offset=0x10000000)

path = ctypes.create_string_buffer(b"/tmp/m1-uring")
sqe = bytearray(64)
# opcode, flags, ioprio, fd, off, addr, len (mode), open_flags; then user_data.
IORING_OP_OPENAT, AT_FDCWD = 18, -100
struct.pack_into("<BBHiQQII", sqe, 0, IORING_OP_OPENAT, 0, 0, AT_FDCWD, 0,
                 ctypes.addressof(path), 0, os.O_RDONLY)
struct.pack_into("<Q", sqe, 32, 0x4D31)
sqes[0:64] = bytes(sqe)
tail = struct.unpack_from("<I", sqr, sq_tail)[0]
mask = struct.unpack_from("<I", sqr, sq_mask)[0]
struct.pack_into("<I", sqr, sq_array + (tail & mask) * 4, 0)
struct.pack_into("<I", sqr, sq_tail, tail + 1)

IORING_ENTER_GETEVENTS = 1
n = libc.syscall(ctypes.c_long(SYS_IO_URING_ENTER), ctypes.c_long(ring), ctypes.c_long(1),
                 ctypes.c_long(1), ctypes.c_long(IORING_ENTER_GETEVENTS), ctypes.c_void_p(0),
                 ctypes.c_long(0))
if n < 0:
    e = ctypes.get_errno()
    print(f"m1: io_uring_enter errno {e} ({os.strerror(e)})")
    sys.exit(0)
head = struct.unpack_from("<I", cqr, cq_head)[0]
cmask = struct.unpack_from("<I", cqr, cq_mask)[0]
user_data, res, _cflags = struct.unpack_from("<QiI", cqr, cq_cqes + (head & cmask) * 16)
print(f"m1: uring res={res} user_data={user_data:#x}")
if res >= 0:
    print(f"m1: uring read {os.read(res, 16)!r}")
    os.close(res)
PY

AISME_AGENTD_SOCKET="$W/a.sock" "$B/aisme" run --scope / -- python3 -I "$W/m1.py" > "$W/run.log" 2>&1
sed 's/^/  run: /' "$W/run.log"
# The hot loop drains every millisecond; a second is a thousand ticks of slack.
sleep 1
kill -TERM $D; wait $D
grep -E '^sensor: .* dropped' "$W/agentd.log" | sed 's/^/  /'

"$B/aisme-forensicd" --tail "$W/wal" --once > "$W/wal.txt" 2>&1
CONTROL=$(grep -c 'path="/tmp/m1-control' "$W/wal.txt")
URING=$(grep -c 'path="/tmp/m1-uring' "$W/wal.txt")
RES=$(sed -n 's/^m1: uring res=\(-\{0,1\}[0-9]*\).*/\1/p' "$W/run.log")
echo "  WAL: $CONTROL event(s) for /tmp/m1-control (openat) · $URING for /tmp/m1-uring (io_uring)"
grep -E 'path="/tmp/m1-' "$W/wal.txt" | sed 's/^/    /'
if grep -q '^m1: io_uring unavailable' "$W/run.log"; then
  echo "  M1: SKIP - io_uring is not available to the session; the reason is above"
elif [ "$CONTROL" -lt 1 ]; then
  echo "  M1: FAIL - the control open was not sensed, so there is nothing to compare against"
elif [ -z "$RES" ] || [ "$RES" -lt 0 ]; then
  echo "  M1: SKIP - the io_uring open did not succeed (res=${RES:-none}); nothing was read through it"
elif [ "$URING" -eq 0 ]; then
  echo "  M1: GAP - the io_uring open returned descriptor $RES and read the file, and the sensor recorded 0 events for it"
else
  echo "  M1: COVERED - the sensor recorded $URING event(s) for the io_uring open"
fi
