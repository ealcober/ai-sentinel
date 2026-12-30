---
name: a-terminal-sends-more-than-keys
description: Bytes read from a terminal are not all typed by a person; an answer read from one must be a single byte with silence around it
type: domain
---

An arrow is `ESC [ A`, a mouse movement carries digits, and a paste arrives whole. A program can also put a
question to the terminal (`ESC[6n`, `ESC[c`), and the reply enters the input as if it had been typed:
in `xterm`, `ESC[1;1R` answered a prompt whose *allow once* key is `1`.

**Why it matters:** a prompt that takes the first byte it knows is answered by whatever holds that byte.
Another process can read the same terminal too, so `poll` saying there is something does not mean the read
will find it: read without blocking.

**Source:** `docs/28` point 3, measured on a host with kernel 7.3, 2026-12-30.
