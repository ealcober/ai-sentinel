#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# secret-scan — find credentials before they are published.
#
# The repository is public. A credential that reaches `origin` is compromised the
# moment it lands: forks, mirrors and scrapers copy it within minutes, and
# deleting it later rewrites published history without un-leaking anything. So
# the only scan that matters is the one that runs *before* the push.
#
# Usage, rules, exit codes and how to answer a finding: README.md beside this file.
#
#   secret-scan.sh --staged     what the next commit would publish (the index)
#   secret-scan.sh --tree       tracked files plus untracked, unignored ones —
#                               everything `git add -A` would sweep in
#   secret-scan.sh --history    every commit on every ref, i.e. what a clone of
#                               this repository already contains
#   secret-scan.sh --self-test  plant one secret per rule in a throwaway repo
#                               and prove each mode finds them, and that a clean
#                               repo passes
#
# Exit: 0 nothing found · 1 at least one finding · 2 usage error or not a git repo.

set -uo pipefail

# --- The rules -----------------------------------------------------------------
#
# One rule per line: <name><TAB><extended regex>.
#
# **High-signal shapes only.** Each is a credential format with a fixed prefix
# and length that a provider issues, so a match is almost never innocent. Generic
# heuristics ("password = ...", "token: ...") are deliberately absent: in a
# security product's own source and documentation they fire on every example,
# and a scanner that cries wolf is a scanner people learn to bypass with
# --no-verify. If a provider's format is missing, add a line here and a planted
# sample in self_test() — a rule nobody has seen match is not a rule.
#
# None of these lines matches itself (each regex needs characters its own
# source text does not have where it needs them), which `--tree` over this
# repository proves on every run.
#
# The last three rules give parity with GitHub's *generic* (non-provider) patterns —
# private keys, connection strings with a password, HTTP Basic and Bearer headers — which
# GitHub documents under its paid Secret Protection and does not confirm as free for a
# public repository, so they are checked here instead (docs/22 point 9). `private-key`
# above already covers the EC, RSA, OpenSSH and PGP key formats in that list.
#
# `(^|[^A-Za-z0-9])` is a left boundary: without it `sk-…` would match inside
# ordinary kebab-case words such as "risk-…" in a long Markdown anchor.
RULES=$(cat <<'EOF'
private-key	-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----
aws-access-key-id	(^|[^A-Za-z0-9])(AKIA|ASIA)[0-9A-Z]{16}
github-token	(^|[^A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36}
github-fine-grained-pat	github_pat_[A-Za-z0-9_]{60,}
anthropic-api-key	(^|[^A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}
openai-api-key	(^|[^A-Za-z0-9])sk-(proj-)?[A-Za-z0-9_-]{40,}
slack-token	(^|[^A-Za-z0-9])xox[abposr]-[A-Za-z0-9-]{10,}
slack-webhook	hooks\.slack\.com/services/T[A-Za-z0-9_/]{10,}
discord-webhook	discord(app)?\.com/api/webhooks/[0-9]{5,}/
google-api-key	(^|[^A-Za-z0-9])AIza[0-9A-Za-z_-]{35}
gitlab-token	(^|[^A-Za-z0-9])glpat-[A-Za-z0-9_-]{20}
npm-token	(^|[^A-Za-z0-9])npm_[A-Za-z0-9]{36}
stripe-live-key	(^|[^A-Za-z0-9])(sk|rk)_live_[0-9A-Za-z]{24,}
jwt	eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}
url-with-password	[a-z][a-z0-9+.-]*://[^/:@[:space:]]+:[^/@[:space:]]{3,}@[A-Za-z0-9.-]+
http-basic-auth-header	[Aa]uthorization:[[:space:]]*Basic[[:space:]]+[A-Za-z0-9+/]{16,}={0,2}
http-bearer-auth-header	[Aa]uthorization:[[:space:]]*Bearer[[:space:]]+[A-Za-z0-9._~+/-]{20,}=*
EOF
)

# File names that are credentials whatever they contain. `.env.example` is the
# documented exception (a template with no values), matching `.gitignore`.
RISKY_NAMES='(^|/)(\.env(\.[^/]*)?|id_(rsa|dsa|ecdsa|ed25519)|[^/]*\.(pem|key|p12|pfx|jks|keystore)|credentials(\.json)?|\.netrc|\.npmrc|\.pypirc|settings\.local\.json|\.mcp\.json)$'
RISKY_EXCEPT='(^|/)\.env\.example$'

die() { echo "secret-scan: $*" >&2; exit 2; }

# Print a finding without printing the secret. Terminal output gets pasted into
# issues, chats and logs, and a scanner that echoes the full key has just
# published it a second time. The first six characters and the length are
# enough to find it.
#   stdin: git grep -o output, "<where>:<line>:<match>" where <where> is a path
#          (or "<rev>:<path>" in history mode)
#   $1:    rule name     $2: number of leading ':'-fields before the match
report() {
  awk -v rule="$1" -v nf="$2" -F: '{
    where = $1; for (i = 2; i < nf; i++) where = where ":" $i
    m = $(nf + 1); for (i = nf + 2; i <= NF; i++) m = m ":" $i
    sub(/^[^A-Za-z0-9-]/, "", m)      # drop the boundary character the regex consumed
    printf "FOUND  %-24s %s:%s  %s… (%d chars)\n", rule, where, $nf, substr(m, 1, 6), length(m)
  }'
}

# Content scan of the index or the working tree. $1 = staged | tree.
scan_content() {
  local mode=$1 found=0 name re out
  while IFS=$'\t' read -r name re; do
    [ -n "$name" ] || continue
    case $mode in
      staged) out=$(git grep --cached -nIoE -e "$re" 2>/dev/null) ;;
      tree)   out=$(git grep --untracked -nIoE -e "$re" 2>/dev/null) ;;
    esac
    if [ -n "$out" ]; then
      printf '%s\n' "$out" | report "$name" 2
      found=1
    fi
  done <<< "$RULES"
  return $found
}

# Content scan of every commit on every ref.
#
# **One pass over `git log -p`, added lines only**, rather than `git grep` over
# each revision: the latter re-reads the whole tree once per commit and per
# rule, which took longer than five minutes on this repository's ~300 commits.
# Every line ever committed appears as an added line in the commit that
# introduced it, so this still covers content that was later deleted.
#
# The log is written once to a temporary file; each rule greps it for line
# numbers; one awk pass maps those line numbers back to commit, path and the
# line's number in the file (from the hunk headers), and keeps the first
# sighting of each (path, secret) so one leaked key is reported once.
scan_history() {
  local log hits found=0 name re
  log=$(mktemp) && hits=$(mktemp) || die "mktemp failed"
  git log --all -p --no-color --no-ext-diff --format='commit %H' > "$log"
  while IFS=$'\t' read -r name re; do
    [ -n "$name" ] || continue
    # "<log line>:<match>" for every match on an added line; the rule name rides along.
    grep -noE -e "$re" "$log" | awk -v rule="$name" -F: '{ n = $1; sub(/^[^:]*:/, ""); print n "\t" rule "\t" $0 }' >> "$hits"
  done <<< "$RULES"
  if [ -s "$hits" ]; then
    # -F is the hits file's tab; the log's header lines are read from $0 by hand.
    awk -F'\t' '
      NR == FNR { want[$1] = want[$1] $2 "\t" $3 "\n"; next }
      /^commit [0-9a-f]+$/      { commit = substr($0, 8, 8); next }
      /^\+\+\+ b\//              { path = substr($0, 7); next }
      /^@@ /                    { split($0, w, " "); split(w[3], h, ","); ln = substr(h[1], 2) - 1; next }
      /^\+/                     { ln++; if (FNR in want) emit(); next }
      /^ /                      { ln++ }
      function emit(   n, i, parts, m) {
        n = split(want[FNR], parts, "\n")
        for (i = 1; i < n; i++) {
          split(parts[i], f, "\t"); m = f[2]
          sub(/^[^A-Za-z0-9-]/, "", m)
          if (seen[path SUBSEP m]++) continue
          printf "FOUND  %-24s %s:%s:%d  %s… (%d chars)\n", f[1], commit, path, ln, substr(m, 1, 6), length(m)
        }
      }
    ' "$hits" "$log" | grep . && found=1
  fi
  rm -f "$log" "$hits"
  return $found
}

# Name scan: a credential file is a finding even when its content matches no rule.
scan_names() {
  local mode=$1 names
  case $mode in
    staged)  names=$(git diff --cached --name-only --diff-filter=ACR) ;;
    tree)    names=$(git ls-files --cached --others --exclude-standard) ;;
    history) names=$(git log --all --name-only --format= | sort -u) ;;
  esac
  names=$(printf '%s\n' "$names" | grep -E "$RISKY_NAMES" | grep -vE "$RISKY_EXCEPT")
  if [ -n "$names" ]; then
    printf '%s\n' "$names" | sed 's/^/FOUND  credential-file-name     /'
    return 1
  fi
  return 0
}

run() {
  local mode=$1 rc=0
  git rev-parse --git-dir >/dev/null 2>&1 || die "not inside a git repository"
  case $mode in
    history) scan_history || rc=1 ;;
    *) scan_content "$mode" || rc=1 ;;
  esac
  scan_names "$mode" || rc=1
  if [ $rc = 0 ]; then
    echo "secret-scan --$mode: PASS — no credential found"
  else
    echo "secret-scan --$mode: FAIL — see README.md beside this script for how to answer a finding" >&2
  fi
  return $rc
}

# Plant one sample per rule in a throwaway repository and check every mode.
# The samples are assembled from pieces at runtime so that this file itself
# never contains a string any rule matches.
self_test() {
  local dir fails=0
  dir=$(mktemp -d) || die "mktemp failed"
  trap 'rm -rf "$dir"' RETURN
  (
    cd "$dir" || exit 2
    git init -q . && git config user.email t@t && git config user.name t
    q() { printf '%*s' "$1" '' | tr ' ' "$2"; }   # $1 copies of character $2
    # The '@' arrives through a variable: a split by quotes alone still left
    # this file's own source matching url-with-password, since quotes are
    # characters the rule accepts.
    at=@
    {
      echo "-----BEGIN ""RSA PRIVATE KEY-----"
      echo "id = AK""IA$(q 16 Q)"
      echo "gh = gh""p_$(q 36 a)"
      echo "pat = github""_pat_$(q 70 b)"
      echo "ant = sk-""ant-$(q 30 c)"
      echo "oai = sk-""proj-$(q 45 d)"
      echo "slack = xo""xb-$(q 20 1)"
      echo "hook = https://hooks.slack"".com/services/T$(q 20 E)"
      echo "dc = https://discord""app.com/api/webhooks/1234567/x"
      echo "g = AI""za$(q 35 f)"
      echo "gl = gl""pat-$(q 20 g)"
      echo "npm = np""m_$(q 36 h)"
      echo "st = sk""_live_$(q 24 i)"
      echo "jwt = ey""J$(q 12 j).ey""J$(q 12 k).$(q 12 l)"
      echo "db = postgres://admin:hunter2${at}db.internal"
      echo "basic = Authorization: Ba""sic $(q 20 m)=="
      echo "bearer = Authorization: Bea""rer $(q 30 n)"
    } > planted.txt
    echo "nothing to see" > clean.txt
    touch ".env"
    git add clean.txt && git commit -qm clean
    # 1. A clean index and tree pass.
    if ! out=$(bash "$SELF" --staged 2>&1); then echo "self-test: a clean index failed: $out"; exit 1; fi
    # 2. --tree sees the untracked files.
    out=$(bash "$SELF" --tree 2>&1); expect_all "$out" tree || exit 1
    # 3. --staged sees them once added.
    git add -f planted.txt .env
    out=$(bash "$SELF" --staged 2>&1); expect_all "$out" staged || exit 1
    # 4. --history sees them committed, and still sees them after deletion.
    git commit -qm planted && git rm -q planted.txt .env && git commit -qm removed
    out=$(bash "$SELF" --history 2>&1); expect_all "$out" history || exit 1
  ) || fails=1
  if [ $fails = 0 ]; then echo "secret-scan --self-test: PASS — every rule fired in every mode, and a clean repo passed"; fi
  return $fails
}

# Every rule name and the file-name check must appear in a mode's output.
expect_all() {
  local out=$1 mode=$2 name missing=""
  while IFS=$'\t' read -r name _; do
    [ -n "$name" ] || continue
    grep -q "FOUND  $name " <<< "$out" || missing="$missing $name"
  done <<< "$RULES"
  grep -q "credential-file-name" <<< "$out" || missing="$missing credential-file-name"
  # The secret itself must never be printed whole.
  if grep -q "$(printf '%*s' 30 '' | tr ' ' c)" <<< "$out"; then missing="$missing (a full secret was printed)"; fi
  if [ -n "$missing" ]; then echo "self-test: --$mode missed:$missing"; return 1; fi
  return 0
}

SELF=$(readlink -f "$0")
case "${1:-}" in
  --staged)    run staged ;;
  --tree)      run tree ;;
  --history)   run history ;;
  --self-test) self_test ;;
  *) sed -n '2,22p' "$0" >&2; exit 2 ;;
esac
