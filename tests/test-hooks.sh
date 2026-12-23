#!/usr/bin/env bash
# Hermetic behavior tests for .claude/hooks/pre-bash-guard.sh. No network.
# Each test builds a fixture project in its own temp dir: a git repo holding
# a copy of the hook, scripts/lib/common.sh, and a security-config.yaml made
# from security-config.example.yaml. A PreToolUse payload, built with
# json.dumps, is piped into the hook. Only what Claude Code observes is
# checked: allow is exit 0 with empty stdout; deny is exit 0 with exactly one
# hookSpecificOutput deny object on stdout. A gitleaks stub in $T/bin comes
# first on PATH.
set -euo pipefail
export LC_ALL=C

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly REPO
readonly HOOK="$REPO/.claude/hooks/pre-bash-guard.sh"
readonly LIB="$REPO/scripts/lib/common.sh"
readonly EXAMPLE_CONFIG="$REPO/security-config.example.yaml"

SUITE_TMP="$(mktemp -d)"
readonly SUITE_TMP
trap 'rm -rf -- "$SUITE_TMP"' EXIT

passed=0
failed=0
T=""
PY=""
RC=0

for file in "$HOOK" "$LIB" "$EXAMPLE_CONFIG"; do
  [[ -f "$file" ]] || { printf 'error: missing %s\n' "$file" >&2; exit 1; }
done
command -v git > /dev/null || { printf 'error: git is not on PATH\n' >&2; exit 1; }
# Probe, not just look up: on Windows "python3" can be a Store stub.
for cand in python3 python; do
  if command -v "$cand" > /dev/null 2>&1 && "$cand" -I -c 'import json' > /dev/null 2>&1; then
    PY="$cand"
    break
  fi
done
[[ -n "$PY" ]] || { printf 'error: no working python3 or python on PATH\n' >&2; exit 1; }
readonly PY

# gitleaks stub: appends its argv as one line to gitleaks.log next to itself,
# copies gitleaks.fixture (default "[]") to its --report-path, and exits with
# the code in gitleaks.exit (default 0).
cat > "$SUITE_TMP/gitleaks" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
printf '%s' gitleaks >> "$dir/gitleaks.log"
printf ' %s' "$@" >> "$dir/gitleaks.log"
printf '\n' >> "$dir/gitleaks.log"
out=""
while (( $# > 0 )); do
  case "$1" in
    --report-path) out="${2:-}"; shift ;;
    --report-path=*) out="${1#--report-path=}" ;;
  esac
  (( $# > 0 )) && shift
done
if [[ -n "$out" ]]; then
  if [[ -f "$dir/gitleaks.fixture" ]]; then
    cp -- "$dir/gitleaks.fixture" "$out"
  else
    printf '[]\n' > "$out"
  fi
fi
code=0
if [[ -f "$dir/gitleaks.exit" ]]; then code="$(< "$dir/gitleaks.exit")"; fi
exit "$code"
EOF
chmod +x -- "$SUITE_TMP/gitleaks"

# --- helpers (run inside a test's subshell) ---------------------------------

fail() { printf 'assertion failed: %s\n' "$1" >&2; exit 1; }

# init_repo DIR: a git repo with a local identity.
init_repo() {
  git init -q "$1"
  git -C "$1" config user.email test@example.com
  git -C "$1" config user.name test
  git -C "$1" config core.autocrlf false
  git -C "$1" config commit.gpgsign false
}

# stage REPO PATH CONTENT: write PATH under REPO and stage it.
stage() {
  mkdir -p -- "$(dirname -- "$1/$2")"
  printf '%s\n' "$3" > "$1/$2"
  git -C "$1" add -- "$2"
}

# make_fixture [VARIANT]: $T/proj, a git repo with README.md and settings.ini
# committed, plus untracked copies of the hook, common.sh, and the config.
# VARIANT: example (default), empty-staging, bad-entry, no-config, no-lib,
# empty-production (the staging URL is a live site that no list names),
# or hook-only (the hook and nothing else, as if only .claude/ was copied).
make_fixture() {
  local variant="${1:-example}" proj="$T/proj"
  mkdir -p -- "$proj/.claude/hooks"
  cp -- "$HOOK" "$proj/.claude/hooks/pre-bash-guard.sh"
  if [[ "$variant" != "no-lib" && "$variant" != "hook-only" ]]; then
    mkdir -p -- "$proj/scripts/lib"
    cp -- "$LIB" "$proj/scripts/lib/common.sh"
  fi
  case "$variant" in
    example|no-lib) cp -- "$EXAMPLE_CONFIG" "$proj/security-config.yaml" ;;
    empty-staging)
      sed 's#"https://staging.example-test.net"#""#' "$EXAMPLE_CONFIG" > "$proj/security-config.yaml" ;;
    bad-entry)
      sed 's#"app.example.com"#"ex*ample.com"#' "$EXAMPLE_CONFIG" > "$proj/security-config.yaml" ;;
    empty-production)
      printf '%s\n' 'project:' '  production_domains: []' '  staging_url: "https://example.com"' \
        > "$proj/security-config.yaml" ;;
    no-config|hook-only) ;;
    *) fail "unknown fixture variant $variant" ;;
  esac
  init_repo "$proj"
  printf '# demo\n' > "$proj/README.md"
  printf 'level = info\n' > "$proj/settings.ini"
  git -C "$proj" add README.md settings.ini
  git -C "$proj" commit -q -m init
}

# payload COMMAND [CWD [KIND]]: write a PreToolUse payload to $T/payload.json.
# KIND: bash (default); monitor or powershell (that tool_name); other-tool (tool_name
# Read, same tool_input); mcp__* (that tool_name, with COMMAND as its query);
# no-command (tool_input without command); number-command (command is 42).
# Values reach python through files, so Git Bash never rewrites them as paths.
payload() {
  printf '%s' "$1" > "$T/cmd.txt"
  printf '%s' "${2:-$T/proj}" > "$T/cwd.txt"
  "$PY" -I -c '
import json, sys
cmd_file, cwd_file, kind = sys.argv[1:4]
with open(cmd_file, encoding="utf-8") as handle:
    cmd = handle.read()
with open(cwd_file, encoding="utf-8") as handle:
    cwd = handle.read()
tool_name = "Bash"
tool_input = {"command": cmd, "description": "test"}
if kind == "other-tool":
    tool_name = "Read"
elif kind == "powershell":
    tool_name = "PowerShell"
elif kind == "monitor":
    tool_name = "Monitor"
elif kind == "monitor-ws":
    tool_name = "Monitor"
    tool_input = {"ws": {"url": "wss://example.com"}}
elif kind.startswith("mcp__"):
    tool_name = kind
    tool_input = {"project_id": "p", "query": cmd}
elif kind == "no-command":
    tool_input = {"description": "test"}
elif kind == "number-command":
    tool_input = {"command": 42, "description": "test"}
elif kind != "bash":
    sys.exit("unknown payload kind " + kind)
sys.stdout.write(json.dumps({
    "session_id": "s",
    "transcript_path": "/x",
    "cwd": cwd,
    "permission_mode": "default",
    "hook_event_name": "PreToolUse",
    "tool_name": tool_name,
    "tool_input": tool_input,
    "tool_use_id": "t",
}))
' "$T/cmd.txt" "$T/cwd.txt" "${3:-bash}" > "$T/payload.json"
}

# raw_payload TEXT: stdin for the hook, byte for byte.
raw_payload() { printf '%s' "$1" > "$T/payload.json"; }

# run_hook [DIR]: pipe $T/payload.json into the fixture's hook from DIR
# (default $T/proj). RC gets the exit code; stdout and stderr go to
# $T/out and $T/err.
run_hook() {
  RC=0
  (cd -- "${1:-$T/proj}" && CLAUDE_PROJECT_DIR="$T/proj" bash "$T/proj/.claude/hooks/pre-bash-guard.sh") \
    < "$T/payload.json" > "$T/out" 2> "$T/err" || RC=$?
}

expect_allow() {
  [[ "$RC" == 0 ]] || fail "exit code $RC, want 0; stderr: $(< "$T/err")"
  [[ ! -s "$T/out" ]] || fail "want allow (empty stdout), got: $(< "$T/out")"
}

# expect_deny, expect_ask [REASON_PART...]: exit 0, stdout is exactly that
# decision, and the reason contains every REASON_PART.
expect_deny() { expect_decision deny "$@"; }
expect_ask() { expect_decision ask "$@"; }

expect_decision() {
  local decision="$1"
  shift
  [[ "$RC" == 0 ]] || fail "exit code $RC, want 0; stderr: $(< "$T/err")"
  "$PY" -I -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        obj = json.load(handle)
except ValueError:
    sys.exit(1)
if not isinstance(obj, dict) or set(obj) != {"hookSpecificOutput"}:
    sys.exit(1)
out = obj["hookSpecificOutput"]
want = {"hookEventName", "permissionDecision", "permissionDecisionReason"}
if not isinstance(out, dict) or set(out) != want:
    sys.exit(1)
if out["hookEventName"] != "PreToolUse" or out["permissionDecision"] != sys.argv[2]:
    sys.exit(1)
reason = out["permissionDecisionReason"]
if not isinstance(reason, str) or not reason.startswith("pre-bash-guard: "):
    sys.exit(1)
sys.stdout.write(reason)
' "$T/out" "$decision" > "$T/reason" || fail "stdout is not the $decision object: $(< "$T/out")"
  local part
  for part in "$@"; do
    grep -qF -- "$part" "$T/reason" || fail "reason lacks '$part': $(< "$T/reason")"
  done
}

# expect_not_echoed VALUE: VALUE is in neither stdout nor stderr.
expect_not_echoed() {
  ! grep -qF -- "$1" "$T/out" || fail "a secret value was printed on stdout"
  ! grep -qF -- "$1" "$T/err" || fail "a secret value was printed on stderr"
}

# expect_gitleaks_args ARG...: some gitleaks call had every ARG.
expect_gitleaks_args() {
  [[ -s "$T/bin/gitleaks.log" ]] || fail "gitleaks never ran"
  local line arg ok
  while IFS= read -r line; do
    ok=1
    for arg in "$@"; do
      [[ " $line " == *" $arg "* ]] || ok=0
    done
    (( ok == 1 )) && return 0
  done < "$T/bin/gitleaks.log"
  fail "no gitleaks call with $*: $(< "$T/bin/gitleaks.log")"
}

# Built at run time, so this file never holds a key-shaped string.
fake_aws_key() {
  "$PY" -I -c 'import secrets, string, sys; sys.stdout.write("AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)))'
}

# --- runner -----------------------------------------------------------------

# untracked_key_denied CWD COMMAND: an untracked file in sub/ holds a token, and
# COMMAND, run from proj/CWD, adds and commits it.
untracked_key_denied() {
  local key
  key="ghp_$(printf 'a%.0s' {1..36})"
  make_fixture
  printf '%s\n' "security-config.yaml" >> "$T/proj/.git/info/exclude"
  mkdir -p -- "$T/proj/sub" "$T/proj/other"
  printf '%s\n' "$key" > "$T/proj/sub/leak.txt"
  payload "$2" "$T/proj/$1"
  run_hook
  expect_deny "sub/leak.txt" "github-token"
  expect_not_echoed "$key"
}

# run_test NAME FUNCTION [ARG...]
run_test() {
  local name="$1" rc
  shift
  T="$(mktemp -d "$SUITE_TMP/t.XXXXXX")"
  mkdir -- "$T/bin" "$T/home"
  cp -- "$SUITE_TMP/gitleaks" "$T/bin/gitleaks"
  set +e
  (
    set -euo pipefail
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE CLAUDE_PROJECT_DIR
    export PATH="$T/bin:$PATH" HOME="$T/home"
    cd -- "$T"
    "$@"
  ) > "$T/test.log" 2>&1
  rc=$?
  set -e
  if (( rc == 0 )); then
    passed=$((passed + 1))
    printf 'PASS %s\n' "$name"
  else
    failed=$((failed + 1))
    printf 'FAIL %s\n' "$name"
    sed 's/^/    /' "$T/test.log" | tail -n 15
  fi
  rm -rf -- "$T"
}

# --- cases: any command -----------------------------------------------------

# hook_case VARIANT WANT COMMAND [REASON_PART...]: in a VARIANT fixture the
# hook's decision on COMMAND, run from $T/proj, is WANT (allow or deny).
hook_case() {
  local variant="$1" want="$2" cmd="$3"
  shift 3
  make_fixture "$variant"
  payload "$cmd"
  run_hook
  if [[ "$want" == "allow" ]]; then expect_allow; else expect_deny "$@"; fi
}

non_bash_tool_allowed() {
  make_fixture
  payload "nuclei -u https://example.com" "$T/proj" other-tool
  run_hook
  expect_allow
}

# ps_case WANT COMMAND: a PowerShell payload. The hook parses only Bash, so a
# PowerShell commit, push, or scanner must be sent to the Bash tool instead.
ps_case() {
  make_fixture
  payload "$2" "$T/proj" powershell
  run_hook
  if [[ "$1" == "allow" ]]; then expect_allow; else expect_deny "Bash tool"; fi
}

# settings.json must send both shell tools to the hook.
settings_matches_both_shells() {
  "$PY" -I -c '
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    entries = json.load(handle)["hooks"]["PreToolUse"]
for tool in ("Bash", "Monitor", "PowerShell", "mcp__supabase__execute_sql"):
    if not any(re.fullmatch(e["matcher"], tool) for e in entries
               if any("pre-bash-guard.sh" in h["command"] for h in e["hooks"])):
        sys.exit("no PreToolUse matcher sends %s to the guard" % tool)
' "$REPO/.claude/settings.json" || fail "settings.json matcher"
}

# fail_closed_raw TEXT: stdin that is not a usable payload is denied.
fail_closed_raw() {
  make_fixture
  raw_payload "$1"
  run_hook
  expect_deny
}

# fail_closed_kind KIND: a Bash payload whose command is missing or not a string.
fail_closed_kind() {
  make_fixture
  payload "ls" "$T/proj" "$1"
  run_hook
  expect_deny
}

# --- cases: git commit and push ---------------------------------------------

commit_clean_allowed() {
  make_fixture
  stage "$T/proj" notes.txt "plain notes"
  payload "git commit -m x"
  run_hook
  expect_allow
  expect_gitleaks_args gitleaks git --staged --redact
}

# commit_blocked_name PATH: a staged file named PATH is denied, named in the reason.
commit_blocked_name() {
  make_fixture
  local value
  value="envvalue${RANDOM}${RANDOM}q"
  stage "$T/proj" "$1" "DB_PASSWORD=$value"
  payload "git commit -m x"
  run_hook
  expect_deny "$1"
  expect_not_echoed "$value"
}

# env_example_allowed NAME
env_example_allowed() {
  make_fixture
  stage "$T/proj" "$1" "DB_PASSWORD="
  payload "git commit -m x"
  run_hook
  expect_allow
}

commit_aws_key_denied() {
  make_fixture
  local key
  key="$(fake_aws_key)"
  stage "$T/proj" config/aws.ini "aws_access_key_id = $key"
  payload "git commit -m x"
  run_hook
  expect_deny "config/aws.ini" "aws-access-key"
  expect_not_echoed "$key"
}

commit_private_key_denied() {
  make_fixture
  local header="-----BEGIN RSA PRIVATE"
  stage "$T/proj" id_rsa.txt "$header KEY-----"
  payload "git commit -m x"
  run_hook
  expect_deny "id_rsa.txt" "private-key"
}

# The payload cwd is $T/proj, which has nothing staged; the commit runs in
# the nested repo sub/, which has a staged .env.
commit_after_cd_denied() {
  make_fixture
  init_repo "$T/proj/sub"
  stage "$T/proj/sub" .env "TOKEN=x"
  payload "cd sub && git commit -m x"
  run_hook
  expect_deny ".env"
}

# The payload cwd is $T, which is not a git repo; git -C points into proj.
commit_dash_c_denied() {
  make_fixture
  stage "$T/proj" .env "TOKEN=x"
  payload "git -C proj commit -m x" "$T"
  run_hook "$T"
  expect_deny ".env"
}

# commit -a takes tracked changes that are not staged yet.
commit_all_unstaged_key_denied() {
  make_fixture
  local key
  key="$(fake_aws_key)"
  printf 'key = %s\n' "$key" >> "$T/proj/settings.ini"
  payload "git commit -am x"
  run_hook
  expect_deny "settings.ini"
  expect_not_echoed "$key"
}

# Claude Code on Windows sends cwd as a Windows path.
commit_windows_cwd_denied() {
  make_fixture
  stage "$T/proj" .env "TOKEN=x"
  local win
  win="$(cygpath -w -- "$T/proj")"
  payload "git commit -m x" "$win"
  run_hook
  expect_deny ".env"
}

# push_case WANT: one commit is pushed to a local bare origin, then a second,
# unpushed commit adds .env (deny) or a clean file (allow).
push_case() {
  make_fixture
  git init -q --bare "$T/origin.git"
  git -C "$T/proj" remote add origin "$T/origin.git"
  git -C "$T/proj" push -q -u origin HEAD 2> /dev/null
  if [[ "$1" == "deny" ]]; then
    stage "$T/proj" .env "TOKEN=x"
  else
    stage "$T/proj" notes.txt "plain notes"
  fi
  git -C "$T/proj" commit -q -m second
  payload "git push"
  run_hook
  if [[ "$1" == "deny" ]]; then
    expect_deny ".env"
  else
    expect_allow
    expect_gitleaks_args gitleaks git --redact
  fi
}

# A commit made on a detached HEAD is on no branch, so the push check must
# include HEAD or it would never see the commit.
push_detached_denied() {
  make_fixture
  git init -q --bare "$T/origin.git"
  git -C "$T/proj" remote add origin "$T/origin.git"
  git -C "$T/proj" push -q -u origin HEAD 2> /dev/null
  git -C "$T/proj" checkout -q --detach
  stage "$T/proj" .env "TOKEN=x"
  git -C "$T/proj" commit -q -m second
  payload "git push origin HEAD:refs/heads/feature"
  run_hook
  expect_deny ".env"
}

gitleaks_leak_denied() {
  make_fixture
  local leak
  leak="leakvalue${RANDOM}${RANDOM}z"
  printf '[{"RuleID": "generic-api-key", "File": "notes.txt", "StartLine": 2, "Secret": "%s", "Match": "token = %s"}]\n' \
    "$leak" "$leak" > "$T/bin/gitleaks.fixture"
  stage "$T/proj" notes.txt "plain notes"
  payload "git commit -m x"
  run_hook
  expect_deny "generic-api-key" "notes.txt:2"
  expect_not_echoed "$leak"
}

gitleaks_error_denied() {
  make_fixture
  printf '1\n' > "$T/bin/gitleaks.exit"
  stage "$T/proj" notes.txt "plain notes"
  payload "git commit -m x"
  run_hook
  expect_deny
}

TOKEN="ghp_$(printf 'a%.0s' {1..36})"
readonly TOKEN

# database_ask COMMAND [KIND]: works with only .claude/ copied, since it needs no config.
database_ask() {
  make_fixture hook-only
  payload "$1" "$T/proj" "${2:-bash}"
  run_hook
  expect_ask "database"
}

# staged_env_denied COMMAND [KIND [REASON]]: .env is staged and COMMAND commits it.
staged_env_denied() {
  make_fixture
  stage "$T/proj" .env "TOKEN=x"
  payload "$1" "$T/proj" "${2:-bash}"
  run_hook
  expect_deny "${3:-.env}"
}

# mcp_allow TOOL QUERY
mcp_allow() {
  make_fixture hook-only
  payload "$2" "$T/proj" "$1"
  run_hook
  expect_allow
}

monitor_websocket_allowed() {
  make_fixture
  payload "" "$T/proj" monitor-ws
  run_hook
  expect_allow
}

# other_repo_denied COMMAND: COMMAND commits in $T/other, not in the payload cwd.
other_repo_denied() {
  make_fixture
  init_repo "$T/other"
  stage "$T/other" .env "TOKEN=x"
  payload "$1"
  run_hook
  expect_deny "which directory git commit runs in"
}

new_repo_denied() {
  make_fixture
  rm -rf -- "$T/proj/.git"
  printf 'TOKEN=x\n' > "$T/proj/.env"
  payload "git init && git add -A && git commit -m x"
  run_hook
  expect_deny "run git init or git clone first"
}

# hidden_by_attributes_denied: .gitattributes turns off the diff of the file.
hidden_by_attributes_denied() {
  make_fixture
  stage "$T/proj" .gitattributes "*.lock -diff"
  stage "$T/proj" x.lock "$TOKEN"
  payload "git commit -m x"
  run_hook
  expect_deny "x.lock"
  git -C "$T/proj" commit -q -m x
  payload "git push"
  run_hook
  expect_deny "x.lock"
}

# utf16_denied COMMAND: PowerShell writes UTF-16.
utf16_denied() {
  make_fixture
  "$PY" -I -c 'import sys; open(sys.argv[1], "wb").write(sys.argv[2].encode("utf-16"))' \
    "$T/proj/u.txt" "$TOKEN"
  payload "git add u.txt && git commit -m x"
  run_hook
  expect_deny "u.txt"
  git -C "$T/proj" add u.txt
  payload "git commit -m x"
  run_hook
  expect_deny "u.txt"
}

large_file_denied() {
  make_fixture
  { printf '%01200000d\n' 0; printf '%s\n' "$TOKEN"; } > "$T/proj/big.txt"
  payload "git add big.txt && git commit -m x"
  run_hook
  expect_deny "big.txt"
}

diff_relative_denied() {
  make_fixture
  git -C "$T/proj" config diff.relative true
  mkdir -- "$T/proj/sub"
  stage "$T/proj" k.txt "$TOKEN"
  payload "git commit -m x" "$T/proj/sub"
  run_hook
  expect_deny "k.txt"
}

# merge_case WANT: a merge commit whose conflict was resolved with a token (deny)
# or with plain text (allow).
merge_case() {
  make_fixture
  local text="plain"
  if [[ "$1" == "deny" ]]; then text="$TOKEN"; fi
  git -C "$T/proj" checkout -q -b side
  stage "$T/proj" README.md "side"
  git -C "$T/proj" commit -q -m side
  git -C "$T/proj" checkout -q -
  stage "$T/proj" README.md "main"
  git -C "$T/proj" commit -q -m main
  ! git -C "$T/proj" merge -q side > /dev/null 2>&1 || fail "the merge had no conflict"
  stage "$T/proj" README.md "$text"
  git -C "$T/proj" commit -q -m merge
  payload "git push"
  run_hook
  if [[ "$1" == "deny" ]]; then expect_deny "README.md" "github-token"; else expect_allow; fi
}

symlink_allowed() {
  make_fixture
  printf '%s\n' "security-config.yaml" >> "$T/proj/.git/info/exclude"
  printf '%s\n' "$TOKEN" > "$T/outside"
  ln -s -- "$T/outside" "$T/proj/link"
  payload "git add link && git commit -m x"
  run_hook
  expect_allow
}

# --- run --------------------------------------------------------------------

readonly TICK=$'\x60'

run_test "allow: ls" hook_case example allow "ls"
run_test "allow: git status" hook_case example allow "git status"
run_test "allow: bash tests/test-tools.sh" hook_case example allow "bash tests/test-tools.sh"
run_test "allow: ls in a project that copied only .claude/" hook_case hook-only allow "ls"
run_test "allow: a non-Bash tool, whatever its input" non_bash_tool_allowed
run_test "settings.json runs the guard for Bash, Monitor, and PowerShell" settings_matches_both_shells
run_test "powershell allow: git status" ps_case allow "git status"
run_test "powershell allow: npm test" ps_case allow "npm test"
run_test "powershell allow: Get-ChildItem" ps_case allow "Get-ChildItem -Recurse src"
run_test "powershell deny: git commit" ps_case deny "git commit -m x"
run_test "powershell deny: git.exe push by full path" ps_case deny \
  '& "C:\Program Files\Git\cmd\git.exe" push origin main'
run_test "powershell deny: nuclei, even on the staging URL" ps_case deny \
  "nuclei -u https://staging.example-test.net"
run_test "powershell deny: zap baseline in docker" ps_case deny \
  "docker run --rm ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com"
run_test "allow: grep for a scanner command line" hook_case example allow 'grep -rn "nuclei -u https://example.com" docs'

run_test "fail closed: stdin is not JSON" fail_closed_raw "not json"
run_test "fail closed: stdin is a JSON array" fail_closed_raw "[]"
run_test "fail closed: stdin is empty" fail_closed_raw ""
run_test "fail closed: tool_input has no command" fail_closed_kind no-command
run_test "fail closed: command is not a string" fail_closed_kind number-command
run_test "fail closed: command has an unclosed quote" hook_case example deny 'echo "unclosed'

run_test "commit: a clean staged file is allowed and gitleaks scans --staged with --redact" commit_clean_allowed
for name in .env.example .env.sample example.env; do
  run_test "commit: staged $name is allowed" env_example_allowed "$name"
done
run_test "commit: staged prod.env is denied" commit_blocked_name prod.env
run_test "commit: staged .env is denied" commit_blocked_name .env
run_test "commit: staged deploy/.env is denied" commit_blocked_name deploy/.env
run_test "commit: staged .env.production is denied" commit_blocked_name .env.production
run_test "commit: staged server.pem is denied" commit_blocked_name server.pem
run_test "commit: staged tls.key is denied" commit_blocked_name tls.key
run_test "commit: a staged AWS access key is denied and never printed" commit_aws_key_denied
run_test "commit: a staged private key header is denied" commit_private_key_denied
run_test "commit: cd sub && git commit checks the repo in sub" commit_after_cd_denied
run_test "commit: git -C proj commit checks proj" commit_dash_c_denied
run_test "commit: commit -am with an unstaged AWS key in a tracked file is denied" commit_all_unstaged_key_denied
if command -v cygpath > /dev/null 2>&1; then
  run_test "commit: a Windows-form payload cwd is followed" commit_windows_cwd_denied
fi
run_test "push: an unpushed commit that adds .env is denied" push_case deny
run_test "push: a clean unpushed commit is allowed and gitleaks runs with --redact" push_case allow
run_test "push: a commit on a detached HEAD that adds .env is denied" push_detached_denied
run_test "commit: git add -f and git commit in one command is denied" hook_case example deny \
  "git add -f .env && git commit -m x" "git add --force"
run_test "commit: git add in a subdirectory, then a commit from the root, is denied" \
  untracked_key_denied . "cd sub && git add leak.txt && cd .. && git commit -m x"
run_test "commit: git -C sub add, then a commit from the root, is denied" \
  untracked_key_denied . "git -C sub add leak.txt && git commit -m x"
run_test "commit: git add -A from another subdirectory is denied" \
  untracked_key_denied other "git add -A && git commit -m x"
run_test "commit: git add of a parent path is denied" \
  untracked_key_denied other "git add ../sub/leak.txt && git commit -m x"
# shellcheck disable=SC2016  # $D is meant literally
run_test "commit: git add in a directory the hook cannot resolve is denied" hook_case example deny \
  'git -C "$D" add x && git commit -m x' "which directory git add runs in"
run_test "commit: a gitleaks leak is denied without echoing the secret" gitleaks_leak_denied
run_test "commit: gitleaks exiting 1 is denied" gitleaks_error_denied

run_test "commit: git init and git commit in one command is denied" new_repo_denied
run_test "commit: GIT_DIR pointing at another repo is denied" other_repo_denied "GIT_DIR=../other/.git git commit -m x"
run_test "commit: env -C into another repo is denied" other_repo_denied "env -C ../other git commit -m x"
run_test "commit: sudo --chdir into another repo is denied" other_repo_denied "sudo --chdir ../other git commit -m x"
run_test "commit: env -S is denied" staged_env_denied "env -S 'git commit -m x'" bash "env -S"
for wrapped in "setsid" "stdbuf -oL" "ionice -c 3" "sudo --user root"; do
  run_test "commit: $wrapped git commit is denied" staged_env_denied "$wrapped git commit -m x"
done
# shellcheck disable=SC2016  # the hook must see these unexpanded
{
  run_test "commit: \$'git' commit is denied" staged_env_denied '$'"'git' commit -m x"
  run_test "commit: a program name from a variable is denied" staged_env_denied \
    'G=git; $G commit -m x' bash "shell expansion"
  run_test "commit: git commit in \$(( is denied" staged_env_denied 'echo $((git commit -m x) )'
  run_test "allow: arithmetic with a shift" hook_case example allow 'echo $((1<<2)) && git status'
  run_test "allow: \$'...' with an escaped quote" hook_case example allow "echo \$'it\\'s' && git status"
}
run_test "monitor: git commit is checked" staged_env_denied "git commit -m x" monitor
run_test "monitor: a websocket is allowed" monitor_websocket_allowed
run_test "commit, push: a secret in a file with -diff in .gitattributes is denied" hidden_by_attributes_denied
run_test "commit: a secret in a UTF-16 file is denied" utf16_denied
run_test "commit: a secret past the first megabyte is denied" large_file_denied
run_test "commit: diff.relative does not hide files outside the subdirectory" diff_relative_denied
run_test "commit: a secret in the command itself is denied" hook_case example deny \
  "echo $TOKEN > n.txt && git add n.txt && git commit -m x" "the command itself"
# Samples are joined here so this file holds no key-shaped string.
pad="$(printf 'A%.0s' {1..35})"
hex="$(printf '0a1b2c3d%.0s' {1..6})"
for sample in "aws-access-key AKIA ${pad:0:16}" "aws-access-key ASIA ${pad:0:16}" \
  "private-key -----BEGIN|PRIVATE|KEY -----" \
  "github-token ghp _$pad$pad" "github-token gho _$pad$pad" "github-token ghu _$pad$pad" \
  "github-token ghs _$pad$pad" "github-token ghr _$pad$pad" "github-pat github _pat_$pad" \
  "slack-token xox b-$pad" "sk-api-key sk -$pad" "stripe-key sk _live_$pad" "stripe-key rk _test_$pad" \
  "google-api-key AIza $pad" "elevenlabs-key sk _$hex" "groq-key gsk _$hex" "huggingface-token hf _$hex" \
  "replicate-token r8 _$hex" "xai-key xai -$hex" "sendgrid-key SG .${hex:0:22}.${hex:0:43}" \
  "stripe-webhook-secret whsec _${hex:0:32}" "twilio-auth-token twilio _auth_token=${hex:0:32}" \
  "google-oauth-secret GOCSPX -${hex:0:28}" "gitlab-token glpat -${hex:0:20}" "npm-token npm _${hex:0:36}" \
  "supabase-access-token sbp _${hex:0:40}" "slack-webhook https ://hooks.slack.com/services/T0AAAAAAA/B0AAAAAAA/${hex:0:24}" \
  "database-url postgres ://app:hunter22@db.internal/x" "supabase-secret-key sb _secret_$hex" \
  "supabase-service-key eyJ $hex.c2VydmljZV9yb2xl$hex.x"; do
  read -r rule head rest <<< "$sample"
  value="$head$rest"
  run_test "commit: rule $rule sees $head" hook_case example deny \
    "git commit -m '${value//|/ }'" "secret rule $rule "
done
run_test "push: a secret added in a merge commit is denied" merge_case deny
run_test "push: a clean merge commit is allowed" merge_case allow
if [[ "${OSTYPE:-}" != msys* && "${OSTYPE:-}" != cygwin* ]]; then
  run_test "commit: a symlink to a file with a secret is allowed" symlink_allowed
fi

for scan_cmd in "nuclei -u shop.other-company.org" "nikto -h shop.other-company.org" \
  "sqlmap --url=shop.other-company.org" "ffuf -u shop.other-company.org/FUZZ -w words.txt"; do
  run_test "scan deny: a third-party host with no scheme: $scan_cmd" hook_case example deny \
    "$scan_cmd" "not the staging_url host"
done
run_test "scan deny: a target written as a number" hook_case example deny \
  "nuclei -u 2130706433" "host cannot be checked"
run_test "scan allow: nikto on the bare staging host" hook_case example allow "nikto -h staging.example-test.net"
run_test "scan allow: nuclei on the staging URL" hook_case example allow "nuclei -u https://staging.example-test.net"
run_test "scan allow: nuclei on HTTPS://STAGING.EXAMPLE-TEST.NET." \
  hook_case example allow "nuclei -u HTTPS://STAGING.EXAMPLE-TEST.NET."
run_test "scan allow: nuclei -version" hook_case example allow "nuclei -version"
run_test "scan allow: nuclei on staging with -o out.json" \
  hook_case example allow "nuclei -u https://staging.example-test.net -o out.json"

run_test "scan deny: nuclei on staging.example.com, which is not the staging_url host" \
  hook_case example deny "nuclei -u https://staging.example.com" "not the staging_url host"
run_test "scan deny: nuclei on a third-party host" hook_case example deny \
  "nuclei -u https://shop.other-company.org" "shop.other-company.org" "not the staging_url host"
run_test "scan deny: a nuclei image pinned by digest" hook_case example deny \
  "docker run --rm projectdiscovery/nuclei@sha256:$(printf 'a%.0s' {1..64}) -u https://example.com" "example.com"
run_test "scan deny: nuclei on example.com" hook_case example deny \
  "nuclei -u https://example.com" "example.com"
run_test "scan deny: nuclei on www.example.com" hook_case example deny \
  "nuclei -u https://www.example.com" "www.example.com" "example.com"
run_test "scan deny: nuclei on HTTPS://WWW.EXAMPLE.COM." hook_case example deny \
  "nuclei -u HTTPS://WWW.EXAMPLE.COM." "www.example.com"
run_test "scan deny: nuclei on a deep subdomain of *.internal.example.com" hook_case example deny \
  "nuclei -u https://a.b.internal.example.com" "a.b.internal.example.com" "*.internal.example.com"
run_test "scan deny: nuclei on the apex of *.internal.example.com" hook_case example deny \
  "nuclei -u https://internal.example.com" "internal.example.com" "*.internal.example.com"
run_test "scan deny: sqlmap on app.example.com" hook_case example deny \
  'sqlmap -u "https://app.example.com/?id=1"' "app.example.com"
run_test "scan deny: zap baseline in docker" hook_case example deny \
  "docker run --rm ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com" "example.com"
run_test "scan deny: zap-baseline.py" hook_case example deny \
  "zap-baseline.py -t https://example.com" "example.com"
run_test "scan deny: bash -c nuclei" hook_case example deny \
  'bash -c "nuclei -u https://example.com"' "example.com"
run_test "scan deny: sudo nuclei" hook_case example deny \
  "sudo nuclei -u https://example.com" "example.com"
run_test "scan deny: timeout 60 nuclei" hook_case example deny \
  "timeout 60 nuclei -u https://example.com" "example.com"
run_test "scan deny: nuclei after ls &&" hook_case example deny \
  "ls && nuclei -u https://example.com" "example.com"
run_test "scan deny: nuclei on its own line" hook_case example deny \
  $'ls\nnuclei -u https://example.com' "example.com"
run_test "scan deny: nikto on a bare host" hook_case example deny \
  "nikto -h example.com" "example.com"
run_test "scan deny: ffuf on example.com" hook_case example deny \
  "ffuf -u https://example.com/FUZZ -w words.txt" "example.com"
run_test "scan deny: gobuster on app.example.com" hook_case example deny \
  "gobuster dir -u https://app.example.com -w words.txt" "app.example.com"
run_test "scan deny: a production host after a comma" hook_case example deny \
  "nuclei -u https://staging.example-test.net,https://example.com" "example.com"
run_test "scan deny: a production host in --opt=value" hook_case example deny \
  "nuclei --target=https://example.com" "example.com"
run_test "scan deny: a URL with userinfo" hook_case example deny \
  "nuclei -u https://user@example.com" "example.com"
# shellcheck disable=SC2016  # $TARGET is meant literally: the hook must see it unexpanded
run_test "scan deny: target from a variable" hook_case example deny 'nuclei -u "$TARGET"'
run_test "scan deny: target from a command substitution" hook_case example deny \
  "nuclei -u ${TICK}cat t.txt${TICK}"
run_test "scan deny: targets piped into nuclei" hook_case example deny "cat hosts.txt | nuclei"
run_test "scan deny: targets redirected into nuclei" hook_case example deny "nuclei < hosts.txt"
run_test "scan deny: nuclei -l hosts.txt" hook_case example deny "nuclei -l hosts.txt"
run_test "scan deny: nuclei --list=hosts.txt" hook_case example deny "nuclei --list=hosts.txt"
run_test "scan deny: staging_url is empty" hook_case empty-staging deny \
  "nuclei -u https://staging.example-test.net"
run_test "scan deny: the staging URL when no production domain is listed" hook_case empty-production deny \
  "nuclei -u https://example.com" "production_domains is empty"
for scan_cmd in "hydra -l admin -P p.txt example.com http-post-form /login:u=^USER^" "hydra ssh://example.com" \
  "nmap -A example.com" "nmap -p 443 staging.example-test.net shop.other-company.org" "nmap 10.0.0.0/24" \
  "masscan -p80 10.0.0.1" "medusa -h example.com -u admin -P p.txt -M ssh" "wfuzz -w w.txt https://example.com/FUZZ" \
  "wfuzz -w w.txt -u example.com/FUZZ" "feroxbuster -u https://example.com" "feroxbuster --url example.com" \
  "dirsearch -u example.com" "wpscan --url example.com" "docker run --rm instrumentisto/nmap example.com"; do
  run_test "scan deny: $scan_cmd" hook_case example deny "$scan_cmd"
done
for scan_cmd in "nmap -iL hosts.txt" "nmap -iR 100" "hydra -l admin -P p.txt -M hosts.txt ssh"; do
  run_test "scan deny: targets that are not on the command line: $scan_cmd" hook_case example deny \
    "$scan_cmd" "from a file"
done
for scan_cmd in "nmap -sV -p 443 -oN out.txt staging.example-test.net" "nmap --version" \
  "hydra -l admin -P p.txt staging.example-test.net http-post-form /login:u=^USER^" \
  "wfuzz -w w.txt https://staging.example-test.net/FUZZ" "feroxbuster -u https://staging.example-test.net"; do
  run_test "scan allow: $scan_cmd" hook_case example allow "$scan_cmd"
done
run_test "scan deny: no security-config.yaml" hook_case no-config deny \
  "nuclei -u https://staging.example-test.net"
run_test "scan deny: production entry ex*ample.com is a config error" hook_case bad-entry deny \
  "nuclei -u https://staging.example-test.net"
run_test "scan deny: scripts/lib/common.sh is missing" hook_case no-lib deny \
  "nuclei -u https://staging.example-test.net"

for db_cmd in "firebase deploy" "firebase deploy --only firestore:rules" \
  "firebase --project prod deploy --only=hosting,storage" "npx -y firebase-tools@latest deploy --only database" \
  "firebase firestore:delete --all-collections" "firebase database:remove /users" \
  "supabase db push" "npx supabase db push --db-url x" "supabase db reset --linked" "supabase migration up --linked" \
  "npx prisma migrate reset --force" "pnpm exec prisma migrate deploy" "./node_modules/.bin/prisma db push" \
  "dotenv -e .env.prod -- prisma migrate deploy" "yarn drizzle-kit push" "cd api && npx prisma db push" \
  "bash -c 'supabase db push'" "psql -h db.internal -c 'DROP TABLE users'" "mysql app -e 'delete from users'" \
  "supabase db push --dry-run=false" "supabase db push --local=false" "firebase deploy --local" \
  "prisma db push --local" "prisma migrate deploy --dry-run" "firebase deploy -- --help" \
  "dropdb prod" "dropdb -h db.internal prod" "redis-cli FLUSHALL" "redis-cli -h db.internal flushdb" \
  "mysqladmin -h db.internal drop app" "gcloud sql databases delete app --instance=main" \
  "gcloud sql instances delete main" "gcloud --project prod firestore databases delete --database=x" \
  "psql -c 'ALTER TABLE users DISABLE ROW LEVEL SECURITY'" "psql -c 'alter table users no force row level security'" \
  "mongosh --eval 'db.dropDatabase()'" "mongosh app --eval 'db.users.deleteMany({})'" \
  "docker compose exec db psql -U app -c 'truncate users'" $'psql app <<SQL\nDROP TABLE users;\nSQL'; do
  run_test "database ask: ${db_cmd//$'\n'/ }" database_ask "$db_cmd"
done
# shellcheck disable=SC2016  # $TARGETS is meant literally: the hook must see it unexpanded
run_test "database ask: deploy targets from a variable" database_ask 'firebase deploy --only "$TARGETS"'
run_test "database ask: monitor" database_ask "supabase db push" monitor
run_test "database ask: powershell" database_ask "npx supabase db push" powershell
run_test "database ask: powershell redis" database_ask "redis-cli flushall" powershell
run_test "database ask: MCP SQL" database_ask $'select 1;\nDROP\n TABLE users' mcp__supabase__execute_sql
for tool in mcp__supabase__apply_migration mcp__claude_ai_Supabase__reset_branch mcp__firebase__firestore_delete_document \
  mcp__mongodb__drop-database mcp__mongodb__delete-many; do
  run_test "database ask: $tool" database_ask "x" "$tool"
done
run_test "database allow: an MCP query that only reads" mcp_allow mcp__supabase__execute_sql "select dropped from t"
run_test "database allow: an MCP tool that is not a database" mcp_allow mcp__github__create_issue "DROP TABLE users"
run_test "database allow: deleting a git branch over MCP" mcp_allow mcp__github__delete_branch "old"
run_test "database ask: powershell SQL" database_ask "psql -c 'DROP TABLE users'" powershell
for db_cmd in "firebase deploy --only hosting" "firebase deploy --only functions:api,hosting" "firebase emulators:start" \
  "firebase deploy --dry-run" "firebase --help deploy" "npm install firebase" "supabase start" "supabase db reset" \
  "supabase db push --local" "supabase db push --dry-run" "supabase db push --help" "prisma migrate deploy -h" "supabase db diff" "npx prisma generate" \
  "dropdb --help" "redis-cli get flushed" "gcloud sql databases list" "psql app -c 'alter table t enable row level security'" \
  "mongosh --eval 'db.users.find()'" "npx prisma migrate dev" "prisma migrate status" "psql app -c 'select dropped from t'" \
  "grep -rn 'supabase db push' docs" "echo firebase deploy" "git commit -m 'run supabase db push'"; do
  run_test "database allow: $db_cmd" hook_case hook-only allow "$db_cmd"
done
run_test "powershell allow: firebase emulators" ps_case allow "firebase emulators:start"
run_test "a blocked commit is denied even after a database command" staged_env_denied \
  "supabase db push && git commit -m x"

printf '\n%d passed, %d failed\n' "$passed" "$failed"
(( failed == 0 ))
