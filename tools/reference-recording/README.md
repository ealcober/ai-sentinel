# reference-recording

The procedure that records the reference trace (`F0.ASSET.02`): one real Claude Code session on
this repository, observed by the kernel sensor and the intent hook, then sealed into
`tests/fixtures/reference-trace/` by `cargo xtask seal-trace`.

**It loads a BPF program on the host.** That is an exception to `I-12` (no kernel-touching test
runs on a host OS), and the exception is narrow, dated and written down in
[ADR-11](../../docs/adr/11_one-re-record-of-the-reference-trace.md), and the one further recording that
[ADR-14](../../docs/adr/14_one-further-recording-after-attempt-4.md) permits on three conditions. Read
both before running
anything here. The script is the mechanism, and the ADR decides whether it may run.

## Phases

Run as your own user, one phase at a time:

| Phase | What it does | Privilege |
|---|---|---|
| `pin` | Builds at `HEAD` and copies `aisme`, `aisme-agentd` and `aisme-forensicd` aside, with their sha256. Refuses uncommitted source and a `HEAD` that is not on `origin`, so the manifest's `repository_commit` is true | none |
| `smoke` | No sensor. Proves the write scope with three writes (a pseudo-terminal, a thread name, a temp-and-rename in `$HOME`), and a control run under the narrow set that must refuse the last two; every scope admits a pseudo-terminal | none |
| `start` | Refuses the sensor while the fixture is sealed: ADR-14 is spent, and a further load on a host needs a new ADR (`I-12`). Refuses while a daemon is recording, and after a crash points to `stop`. Refuses an earlier recording still in place and prints the command that moves it aside as `discarded-N`. Then installs the intent hook in `~/.claude/settings.json` (backup kept), and starts `aisme-agentd --run --sensor` as your uid with ambient `CAP_BPF`, `CAP_PERFMON` and `CAP_DAC_READ_SEARCH`. It waits for the daemon's own `ipc: serving` line, never for the socket file, which an earlier daemon may have left behind | `sudo` once |
| `session` | `aisme run --scope / -- claude` in the repository, with `started` and `stopped` stamped around it, so `wallclock_seconds` is the session's | none |
| `stop` | Stops the daemon, removes the hook (the settings file returns to its backup), and summarises the WAL from a copy, since `aisme-forensicd --tail` advances a cursor | none |
| `seal [model]` | `cargo xtask seal-trace` with the pinned commit, the agent's version and the session's wall-clock time. It refuses a trace with nothing attributed. `seal-trace --out <dir>` seals into a scratch directory instead of the fixture, which is what a dry run uses | none |

`REC`, `BIN`, `SETTINGS`, `SENSOR=0` and `SESSION_CMD` are overridable for a dry run. `SENSOR=0` starts the
daemon with no sensor and no `sudo`, and `SESSION_CMD` replaces the interactive `claude`. A dry run
exercises every phase except the sensor itself.

## Self-test

```bash
bash tools/reference-recording/selftest.sh
```

It runs `rec.sh` against a scratch `REC`, `HOME` and `SETTINGS`, with a fake `sudo` that only says it
was reached. It needs no privilege and loads no BPF. It checks that `start` refuses the sensor on a
sealed fixture before `sudo`, that a second `start` refuses without the command that moves the WAL and
`stop` restores the settings, that `start` after a crash points to `stop`, and that
`tools/sensor-preconditions/` refuses the sensor too. Exit codes: 0 pass,
1 fail.

## Where things go

Everything lands in `~/.local/share/aisme-rec/`: the pinned binaries, the WAL, the daemon's log
and the settings backup. **The WAL is never committed.** It carries real paths. The trace that
`seal` writes carries hashes instead, and only the trace enters the repository.

## Reading `stop`

- `WAL: N lines` must equal the daemon's `N event(s) drained`.
- `FileOpen` must be non-zero. Zero means the session was not observed.
- `sensor: N event(s) dropped in the kernel` must be `0`. Events the ring or a map could not hold
  never reach the WAL, so this line is the only place they are counted. `stop` says so when it is
  not 0, and `seal` refuses to seal a recording with a non-zero count, or with no count at all
  after a sensor ran. With `SENSOR=0` there is nothing to drop, and `seal` says that instead.
- `inferred denials` counts every `EACCES`/`EPERM` the sensor saw on an open, including reads
  refused by ordinary file permissions (for instance `ps` reading other users'
  `/proc/<pid>/environ`). Under `--scope /` the scope refuses nothing, so none of these are
  Landlock's.
