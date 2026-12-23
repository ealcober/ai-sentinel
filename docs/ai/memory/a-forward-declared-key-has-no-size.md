---
name: a-forward-declared-key-has-no-size
description: F2.WS.04's `unexpected BTF type id 45` is the LPM key Key<[u8; 200]> emitted as a BTF forward declaration; every aya-obj version fails on it, and it reproduces on the host
type: toolchain
---

The policy object `crates/aisme-ebpf-policy` fails to load with `BTF error: unexpected BTF type id 45`.
`bpftool btf dump file` on the object shows type 45 is
`FWD 'Key_3C__5B_u8_3B__20_200_5D__3E_' fwd_kind=struct`, and the inner `LpmTrie`'s `key` member
points at it. A forward declaration has no size, and aya-obj's `type_size` refuses a type with
neither a size nor a referenced type.

Measured on 2026-12-23 with `tools/sensor-study-batch/m3_parse/`, parsing only: aya-obj 0.3.0 (the
pinned one) and 0.6.0 (the newest) fail identically. `Object::parse` makes no `bpf(2)` call, so the
failure reproduces on the host in seconds.

**Why it matters:** an aya upgrade does not unblock `F2.WS.04`, and it would cost a toolchain bump
(aya 0.15 and later, aya-obj 0.5 and later, declare `rust-version` 1.98 against the pinned 1.97.1).

**How to apply:** iterate on the key type with `m3_parse` before any guest boot. The candidates are
a concrete `#[repr(C)]` key struct that the program names, so its full definition reaches the BTF,
or a newer `bpf-linker`. `docs/23` point 16 records the measurement.

**Source:** `docs/23` point 16 and measurement M3, measured on the host 2026-12-23
