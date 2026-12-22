# secret-scan

Finds credentials before they are published. This repository is **public**: a key that reaches
`origin` is compromised the moment it lands, because forks, mirrors and scrapers copy it within
minutes. Removing it afterwards rewrites published history and leaks nothing back. The scan that
matters runs before the push.

## Run it

The local gate runs it as step `F0.GATE.09`: `--staged` on every commit through the pre-commit hook, and `--history` and `--self-test` at `cargo xtask gate --level pr`. Run by hand:


```bash
tools/secret-scan/secret-scan.sh --staged     # what the next commit would publish (the index)
tools/secret-scan/secret-scan.sh --tree       # tracked files plus untracked, unignored ones
tools/secret-scan/secret-scan.sh --history    # every commit on every ref: what a clone already holds
tools/secret-scan/secret-scan.sh --self-test  # proves every rule fires in every mode
```

| Exit | Meaning |
|---|---|
| `0` | nothing found (`PASS`) |
| `1` | at least one finding (`FAIL`), each printed as `FOUND <rule> <where>` |
| `2` | usage error, or not inside a git repository |

`--staged` and `--tree` take about a second. `--history` reads `git log -p` once and takes about
twenty seconds on this repository. Needs only `bash`, `git`, `grep` and `awk`.

## What it looks for

Two checks, both in every mode:

- **Content**: credential formats with a fixed prefix and length that a provider issues. These
  are private keys, AWS access key ids, GitHub tokens (classic and fine-grained), Anthropic and
  OpenAI API keys, Slack tokens and webhooks, Discord webhooks, Google API keys, GitLab and npm
  tokens, Stripe live keys, JWTs, URLs carrying a password in their user-info part (a user name, a colon, a password, then `@` and the host), and HTTP `Authorization` headers with Basic or Bearer credentials. The
  list, one regex per line, is `RULES` at the top of the script.
- **File names** that are credentials whatever they contain: `.env` and `.env.*` (except
  `.env.example`), SSH private keys (`id_rsa`, `id_ed25519`, …), `*.pem`, `*.key`, `*.p12`,
  `*.pfx`, `*.jks`, `*.keystore`, `credentials`/`credentials.json`, `.netrc`, `.npmrc`, `.pypirc`,
  `settings.local.json` and `.mcp.json`.

**Generic heuristics are deliberately absent.** Patterns such as `password = "…"` fire on every
example in a security product's own source and documentation. A scanner that cries wolf teaches
people to commit with `--no-verify`, which is worse than no scanner.

**A finding never prints the secret.** It shows the rule, the location, the first six characters
and the length. Terminal output gets pasted into issues and chats, and echoing the whole key would
publish it a second time.

## Answering a finding

1. **Not yet committed** (`--staged` or `--tree`): remove it from the file, move it to an ignored
   file or an environment variable, and rotate it if it was ever used anywhere shared.
2. **Committed but not pushed**: rewrite the local commit (`git commit --amend`, or an interactive
   rebase done by hand), then scan `--history` again before pushing.
3. **Already pushed**: **rotate the credential first**. It is compromised whatever happens to the
   history. Removing it from the history afterwards is a rewrite of published history and is the
   owner's decision, never a contributor's.
4. **A false positive**: change the example so it no longer has the credential's shape (a
   placeholder such as `<your-key>`). If a real need for an allow-list ever appears, add one with
   its reason. None exists today, on purpose.

## How it is tested

`--self-test` builds a throwaway repository, plants one sample per rule plus a `.env`, and checks
four things:
- a clean index passes;
- `--tree` finds every planted sample while it is untracked;
- `--staged` finds them once they are added;
- `--history` still finds them after they are committed and deleted.

It also checks that no secret is printed whole. The samples are assembled at runtime from pieces,
so the script's own source matches no rule, and `--tree` over this repository proves that on every
run.

A self-test only counts if it can fail. Changing one planted sample so it no longer has its
credential's shape makes `--self-test` exit `1` and name exactly that rule.

## Parity with GitHub's generic patterns

GitHub's *generic* (non-provider) patterns are private keys (EC, RSA, OpenSSH, PGP, generic), MongoDB, MySQL and Postgres connection strings, and HTTP Basic and Bearer authentication headers. GitHub documents them under its paid Secret Protection and does not confirm them as free for a public repository, so they are **not** enabled there. They are covered here instead: `private-key` matches every key format in that list, `url-with-password` matches every connection string that carries a password, and `http-basic-auth-header` and `http-bearer-auth-header` match the two headers. Checked on 2026-12-22 against GitHub's *Supported secret scanning patterns* page.

## Also on

GitHub's own **secret scanning** and **push protection** are enabled on this repository. Push
protection rejects a push that carries a recognised provider token. That check runs on GitHub's
side and complements this one: it never sees what is not pushed, and this script runs earlier.
