#!/usr/bin/env bash
# Tests for the built-in scan, the staging guard, setup.sh, and deploy.sh.
# No network, and nothing to install.
set -euo pipefail
export LC_ALL=C

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly REPO
SUITE_TMP="$(mktemp -d)"
readonly SUITE_TMP
trap 'rm -rf -- "$SUITE_TMP"' EXIT

passed=0
failed=0
T=""
RC=0
PY=""
for cand in python3 python; do
  if "$cand" -I -c 'import json' > /dev/null 2>&1; then PY="$cand"; break; fi
done
[[ -n "$PY" ]] || { printf 'error: no working python on PATH\n' >&2; exit 1; }
readonly PY

fail() { printf 'assertion failed: %s\n' "$1" >&2; exit 1; }
run() { RC=0; "$@" > "$T/out" 2> "$T/err" || RC=$?; }
expect_rc() { [[ "$RC" == "$1" ]] || fail "exit $RC, want $1; stderr: $(< "$T/err")"; }

run_test() {
  local name="$1" rc
  shift
  T="$(mktemp -d "$SUITE_TMP/t.XXXXXX")"
  mkdir -- "$T/proj"
  set +e
  (set -euo pipefail; cd -- "$T"; "$@") > "$T/test.log" 2>&1
  rc=$?
  set -e
  if (( rc == 0 )); then
    passed=$((passed + 1)); printf 'PASS %s\n' "$name"
  else
    failed=$((failed + 1)); printf 'FAIL %s\n' "$name"
    tail -n 15 "$T/test.log" | sed 's/^/    /'
  fi
  rm -rf -- "$T"
}

# --- firebase scanner -------------------------------------------------------

# scan ARG...: run the scan on $T/proj. JSON goes to $T/out.
scan() { run "$PY" -I "$REPO/scripts/security_scan.py" --root "$T/proj" --json "$@"; }

# found WANT [ARG...]: "RULE:SEVERITY:LINE ..." from a scan of $T/proj.
found() {
  local got want="$1"
  shift
  if (( $# == 0 )); then set -- --mode full; fi
  if [[ ! -d "$T/proj/.git" ]]; then git init -q "$T/proj"; fi
  scan "$@"
  case "$want" in *CRITICAL*|*HIGH*) expect_rc 1 ;; *) expect_rc 0 ;; esac
  got="$("$PY" -I -c '
import json, sys
print(" ".join(sorted("%(rule)s:%(severity)s:%(line)s" % f for f in json.load(open(sys.argv[1]))["findings"])))
' "$T/out")"
  want="$(tr ' ' '\n' <<< "$want" | sort | tr '\n' ' ')"
  [[ "$got" == "${want% }" ]] || fail "findings: $got, want: $want"
}

# firestore WANT RULE_LINES...: the rule starts on line 4.
firestore() {
  local want="$1"
  shift
  {
    printf '%s\n' 'rules_version = "2";' 'service cloud.firestore {' ' match /databases/{db}/documents {'
    printf '%s\n' "$@" ' }' '}'
  } > "$T/proj/firestore.rules"
  found "$want"
}

rtdb() {
  printf '%s\n' "$2" > "$T/proj/database.rules.json"
  found "$1"
}

hosting() {
  printf '%s\n' "$2" > "$T/proj/firebase.json"
  found "$1"
}

rtdb_named_in_config() {
  printf '%s\n' '{"database": {"rules": "db/my-rules.json"}}' > "$T/proj/firebase.json"
  mkdir -- "$T/proj/db"
  printf '%s\n' '{"rules": {".write": true}}' > "$T/proj/db/my-rules.json"
  found "public-write:CRITICAL:1"
}

# project_file PATH TEXT: write a file in the test project.
project_file() {
  mkdir -p -- "$(dirname -- "$T/proj/$1")"
  printf '%s\n' "$2" > "$T/proj/$1"
}

readonly OPEN_WRITE='{ match /b/{bucket}/o { match /{x=**} { allow write: if true; } } }'

# named_rules KEY SERVICE: firebase.json names a rules file with an unusual extension.
named_rules() {
  project_file apps/web/firebase.json "{\"$1\": [{\"rules\": \"../../access.txt\"}]}"
  project_file access.txt "service $2 $OPEN_WRITE"
  found "public-write:CRITICAL:1"
}

# bad_rules_path PATH: firebase.json names a rules file that cannot be checked.
bad_rules_path() {
  project_file ../outside.rules "service cloud.firestore $OPEN_WRITE"
  ln -s ../outside.rules "$T/proj/link.rules"
  unreadable firebase.json "{\"firestore\": {\"rules\": \"$1\"}}"
  grep -qF -- "$1" "$T/err" || fail "stderr does not name $1: $(< "$T/err")"
}

# Only the rules file changed, so firebase.json, which says what it is, is not in the diff.
diff_reads_unchanged_config() {
  project_file firebase.json '{"database": {"rules": "access.json"}}'
  project_file access.json '{"rules": {".write": false}}'
  git init -q "$T/proj"
  git -C "$T/proj" add -A
  commit -m base
  found "" --mode diff
  project_file access.json '{"rules": {".write": true}}'
  found "public-write:CRITICAL:1" --mode diff
}

unreadable() {
  printf '%s\n' "$2" > "$T/proj/$1"
  git init -q "$T/proj"
  printf '%s\n' "$TOKEN" > "$T/proj/app.js"
  scan --mode full
  expect_rc 2
  grep -qF -- "$1" "$T/err" || fail "stderr does not name $1: $(< "$T/err")"
  grep -q 'github-token' "$T/out" || fail "the secret next to it was not reported"
}

# --- secrets ----------------------------------------------------------------

TOKEN="ghp_$(printf 'a%.0s' {1..36})"
readonly TOKEN

commit() { git -C "$T/proj" -c user.name=t -c user.email=t@example.invalid commit -q "$@"; }

# secret WANT TEXT [FILE]: TEXT on line 2 of an untracked file.
secret() {
  printf '%s\n' first "$2" > "$T/proj/${3:-app.js}"
  found "$1"
  ! grep -qF -- "$2" "$T/out" || fail "the value was printed"
}

# odd_name NAME: a file name that is not text, or that tries to forge output.
odd_name() {
  git init -q "$T/proj"
  printf '%s\n' "$TOKEN" > "$T/proj/$1"
  # The error handling most terminals get; under LC_ALL=C python is more lenient.
  run env PYTHONIOENCODING=utf-8:strict "$PY" "$REPO/scripts/security_scan.py" --root "$T/proj" --mode full
  expect_rc 1
  [[ ! -s "$T/err" ]] || fail "stderr: $(< "$T/err")"
  [[ "$(wc -l < "$T/out")" -eq 2 ]] || fail "want 2 lines: $(< "$T/out")"
}

long_line() {
  printf '%030000d %s\n' 0 "$TOKEN" > "$T/proj/min.js"
  found "github-token:HIGH:1"
}

utf16_file() {
  "$PY" -I -c 'import sys; open(sys.argv[1], "wb").write(sys.argv[2].encode("utf-16"))' \
    "$T/proj/u.txt" "$TOKEN"
  found "github-token:HIGH:1"
}

history_ignores_attributes() {
  git init -q "$T/proj"
  printf '*.lock -diff\n' > "$T/proj/.gitattributes"
  printf '%s\n' "$TOKEN" > "$T/proj/x.lock"
  git -C "$T/proj" add -A
  commit -m one
  found "github-token:HIGH:0" --mode history
}

diff_sees_only_changes() {
  git init -q "$T/proj"
  printf '%s\n' "$TOKEN" > "$T/proj/old.txt"
  printf 'x\n' > "$T/proj/same.txt"
  git -C "$T/proj" add -A
  commit -m one
  found "" --mode diff
  printf '%s\n' x "$TOKEN" > "$T/proj/same.txt"
  found "github-token:HIGH:2" --mode diff
  git -C "$T/proj" add -A
  commit -m two
  found "" --mode diff
  found "github-token:HIGH:2" --mode diff --base HEAD~1
}

push_file() {
  printf '%s\n' "$TOKEN" > "$T/proj/$1"
  git -C "$T/proj" add -A
  commit -m "$1"
  git -C "$T/proj" push -q "${@:2}" 2> /dev/null
}

# --pushed covers the whole feature branch, or the last push to the default branch.
pushed_feature() {
  git init -q -b main "$T/proj"
  scan --pushed
  expect_rc 2
  git init -q --bare "$T/origin.git"
  git -C "$T/proj" remote add origin "$T/origin.git"
  push_file old.txt -u origin main
  scan --pushed
  expect_rc 2
  grep -q -- '--mode full' "$T/err" || fail "stderr: $(< "$T/err")"
  push_file two.txt
  found "github-token:HIGH:1" --pushed
  grep -q '"path": "two.txt"' "$T/out" || fail "out: $(< "$T/out")"
  git -C "$T/proj" checkout -q -b feature
  push_file f1.txt origin feature
  push_file f2.txt origin feature
  found "github-token:HIGH:1 github-token:HIGH:1" --pushed
  ! grep -q 'two.txt' "$T/out" || fail "a file from main was reported"
  # A merge that was pushed to main still counts as the feature.
  git -C "$T/proj" checkout -q main
  git -C "$T/proj" merge -q feature
  git -C "$T/proj" push -q
  found "github-token:HIGH:1 github-token:HIGH:1" --pushed
  scan --pushed --base HEAD
  expect_rc 2
}

ignored_files_are_skipped() {
  printf '.env\n' > "$T/proj/.gitignore"
  printf '%s\n' "$TOKEN" > "$T/proj/.env"
  found ""
  : > "$T/proj/.gitignore"
  found "secret-file:HIGH:0 github-token:HIGH:1"
}

history_finds_a_deleted_secret() {
  git init -q "$T/proj"
  printf '%s\n' "$TOKEN" > "$T/proj/a.txt"
  git -C "$T/proj" add -A
  commit -m one
  git -C "$T/proj" rm -q a.txt
  commit -m two
  found "" --mode full
  found "github-token:HIGH:0" --mode history
  ! grep -qF -- "$TOKEN" "$T/out" || fail "the value was printed"
}

history_refuses_shallow() {
  git init -q "$T/full"
  local n
  for n in one two; do
    git -C "$T/full" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m "$n"
  done
  git clone -q --depth 1 "file://$T/full" "$T/shallow"
  run "$PY" -I "$REPO/scripts/security_scan.py" --root "$T/shallow" --mode history
  expect_rc 2
  grep -q 'fetch --unshallow' "$T/err" || fail "stderr: $(< "$T/err")"
}

scan_errors() {
  scan
  expect_rc 2
  git init -q "$T/proj"
  scan --base=--output=x
  expect_rc 2
}

# large_file WANT_RC: a token at the end of a 3 MB file is found. A file too big to
# read is an error, not a pass.
large_file() {
  git init -q "$T/proj"
  { printf '%03000000d\n' 0; printf '%s\n' "$TOKEN"; } > "$T/proj/dump.sql"
  found "github-token:HIGH:2"
  : > "$T/proj/dump.sql"
  "$PY" -I -c 'import sys; open(sys.argv[1], "wb").truncate(51 << 20)' "$T/proj/huge.sql"
  scan --mode full
  expect_rc 2
  grep -q '^error: .*huge.sql' "$T/err" || fail "stderr: $(< "$T/err")"
}

nul_byte_file() {
  printf 'a\0b\n%s\n' "$TOKEN" > "$T/proj/app.js"
  found "github-token:HIGH:2"
  git -C "$T/proj" add -A
  commit -m one
  found "github-token:HIGH:0" --mode history
}

# The value has no known shape, so only the file name gives it away.
history_finds_a_deleted_env_file() {
  git init -q "$T/proj"
  printf 'PIN=1\n' > "$T/proj/.env"
  printf 'PIN=\n' > "$T/proj/.env.example"
  git -C "$T/proj" add -A
  commit -m one
  git -C "$T/proj" rm -q .env
  commit -m two
  found "" --mode full
  found "secret-file:HIGH:0" --mode history
}

env_file_names() {
  printf 'PIN=1\n' | tee "$T/proj/prod.env" "$T/proj/example.env" > "$T/proj/.env.sample"
  found "secret-file:HIGH:0"
  grep -q '"path": "prod.env"' "$T/out" || fail "out: $(< "$T/out")"
}

# The commit guard and the scan must agree on what a secret looks like.
rules_match_hook() {
  "$PY" -I -c '
import re, sys
tables = [re.search(r"\nSECRETS = .*?\n\)\)\n", open(p, encoding="utf-8").read(), re.S) for p in sys.argv[1:]]
assert all(tables), "no SECRETS table"
assert tables[0].group(0) == tables[1].group(0), "the SECRETS tables differ"
' "$REPO/.claude/hooks/pre-bash-guard.sh" "$REPO/scripts/security_scan.py"
}

# supabase_jwt WANT ISSUER ROLE: a key with that payload, which base64 can align three ways.
supabase_jwt() {
  local pad key
  for pad in "" a ab; do
    key="$("$PY" -I -c '
import base64, json, sys
enc = lambda v: base64.urlsafe_b64encode(json.dumps(v, separators=(",", ":")).encode()).decode().rstrip("=")
print(".".join((enc({"alg": "HS256", "typ": "JWT"}),
                enc({"iss": sys.argv[1], "ref": sys.argv[2], "role": sys.argv[3]}), "x" * 43)))
' "$2" "$pad" "$3")"
    printf 'createClient(url, "%s")\n' "$key" > "$T/proj/app.js"
    found "$1"
    ! grep -qF -- "$key" "$T/out" || fail "the scan printed the key"
  done
}

# 2 MB of near matches took almost a minute when the key pattern had no length limit.
near_matches_are_fast() {
  "$PY" -I -c 'print("-eyJa" * 400000)' > "$T/proj/app.js"
  git init -q "$T/proj"
  run "$PY" -I -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], timeout=20).returncode)' \
    "$PY" -I "$REPO/scripts/security_scan.py" --root "$T/proj" --mode full
  expect_rc 0
}

# --- staging guard ----------------------------------------------------------

# guard WANT_RC STAGING_URL PROD_FLOW_LIST
guard() {
  printf '%s\n' 'project:' "  production_domains: $3" "  staging_url: \"$2\"" > "$T/c.yaml"
  run bash "$REPO/scripts/staging-guard.sh" "$T/c.yaml"
  expect_rc "$1"
  if [[ "$1" == 0 ]]; then
    [[ "$(< "$T/out")" == "$2" ]] || fail "printed: $(< "$T/out")"
  else
    grep -q '^error: ' "$T/err" || fail "no error line"
    [[ ! -s "$T/out" ]] || fail "a URL was printed"
  fi
}

# A list item under a key that already has a value is malformed. Reading
# production_domains as [] here would allow production.
guard_malformed_config() {
  printf '%s\n' 'project:' '  production_domains: []' '    - "example.com"' \
    '  staging_url: "https://example.com"' > "$T/c.yaml"
  run bash "$REPO/scripts/staging-guard.sh" "$T/c.yaml"
  expect_rc 2
  run bash "$REPO/scripts/staging-guard.sh" "$T/no-such-file"
  expect_rc 2
}

# --- setup.sh module detection ----------------------------------------------

setup_detects_modules() {
  printf '{}\n' > "$T/proj/firebase.json"
  printf 'x\n' > "$T/proj/firestore.rules"
  run bash "$REPO/scripts/setup.sh" --non-interactive --target "$T/proj"
  expect_rc 0
  grep -qx '  database: true' "$T/proj/security-config.yaml" || fail "database is off"
  grep -qx '  firebase_gcp: true' "$T/proj/security-config.yaml" || fail "firebase_gcp is off"
  run bash "$REPO/scripts/staging-guard.sh" "$T/proj/security-config.yaml"
  expect_rc 2
  grep -q 'staging_url is empty' "$T/err" || fail "the guard cannot read the config"
  grep -qx '  api_keys: false' "$T/proj/security-config.yaml" || fail "api_keys is on"
}

# With no production host listed, setup must not write a staging URL that the guard refuses.
setup_needs_production() {
  RC=0
  printf '\n\nhttps://example.com\n\n\n\n\n\n\n\n\n\n\n' \
    | bash "$REPO/scripts/setup.sh" --target "$T/proj" > "$T/out" 2> "$T/err" || RC=$?
  expect_rc 0
  grep -q 'production_domains is empty' "$T/err" || fail "stderr: $(< "$T/err")"
  grep -qx '  staging_url: ""' "$T/proj/security-config.yaml" || fail "staging_url was written"
}

# setup_answers ANSWERS WANT_STAGING: production is example.com.
setup_answers() {
  RC=0
  printf '%b' "$1" | bash "$REPO/scripts/setup.sh" --target "$T/proj" > "$T/out" 2> "$T/err" || RC=$?
  expect_rc 0
  run bash "$REPO/scripts/staging-guard.sh" "$T/proj/security-config.yaml"
  expect_rc 0
  [[ "$(< "$T/out")" == "$2" ]] || fail "staging: $(< "$T/out")"
}

# --- deploy.sh --------------------------------------------------------------

deploy() { run bash "$REPO/scripts/deploy.sh" --target "$T/proj" --non-interactive --guard on "$@"; }

# answer ANSWERS [ARG...]: deploy with its questions answered on stdin.
answer() {
  local answers="$1"
  shift
  RC=0
  printf '%b' "$answers" | bash "$REPO/scripts/deploy.sh" --target "$T/proj" "$@" > "$T/out" 2> "$T/err" || RC=$?
}
guard_is() {
  local got=off
  if grep -qs 'pre-bash-guard.sh' "$T/proj/.claude/settings.json"; then got=on; fi
  [[ "$got" == "$1" ]] || fail "the guard is $got, want $1"
}

# The first question is the guard, the second is whether to write the listed files.
deploy_asks() {
  answer 'y\nn\n'
  expect_rc 0
  grep -q 'The guard' "$T/err" || fail "the guard is not explained: $(< "$T/err")"
  grep -q 'would write scripts/setup.sh' "$T/out" || fail "the changes are not listed"
  [[ -z "$(ls -A -- "$T/proj")" ]] || fail "files were written after a no"
  answer '\n\n'
  [[ -z "$(ls -A -- "$T/proj")" ]] || fail "files were written without a yes"
  answer 'y\n'
  expect_rc 1
  [[ -z "$(ls -A -- "$T/proj")" ]] || fail "files were written with no answer"
  answer '\ny\n'
  expect_rc 0
  [[ -f "$T/proj/scripts/setup.sh" ]] || fail "nothing was written after a yes"
  guard_is off
  answer 'y\ny\n'
  guard_is on
}

deploy_guard_choice() {
  run bash "$REPO/scripts/deploy.sh" --target "$T/proj" --non-interactive
  expect_rc 0
  guard_is off
  project_file .claude/settings.json '{"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Write", "hooks": []}]}}'
  deploy
  guard_is on
  # An update keeps the choice.
  run bash "$REPO/scripts/deploy.sh" --target "$T/proj" --non-interactive
  guard_is on
  deploy --guard off
  expect_rc 0
  guard_is off
  "$PY" -I -c '
import json, sys
assert json.load(open(sys.argv[1])) == {"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Write", "hooks": []}]}}
' "$T/proj/.claude/settings.json" || fail "settings: $(< "$T/proj/.claude/settings.json")"
  deploy --guard maybe
  expect_rc 2
}
tree_hash() { (cd -- "$T/proj" && find . -type f -exec sha256sum {} + | sort | sha256sum); }

deploy_fresh() {
  deploy
  expect_rc 0
  [[ -x "$T/proj/scripts/staging-guard.sh" ]] || fail "staging-guard.sh is not executable"
  [[ -f "$T/proj/.claude/agents/database-auditor.md" ]] || fail "no database-auditor"
  # The copy works on its own, and its own files do not look like secrets.
  git init -q "$T/proj"
  run "$PY" -I "$T/proj/scripts/security_scan.py" --root "$T/proj" --mode full
  expect_rc 0
  grep -qx 'full scan: 0 finding(s)' "$T/out" || fail "scan of a fresh copy: $(< "$T/out")"
  [[ -z "$(find "$T/proj" -name __pycache__)" ]] || fail "the scan left a __pycache__"
  ! grep -qE '[:=]' "$T/proj/.claude/security-team.sha256" || fail "gitleaks may flag the manifest"
  run bash "$T/proj/scripts/setup.sh" --non-interactive --target "$T/proj"
  expect_rc 0
  local before
  before="$(tree_hash)"
  deploy
  expect_rc 0
  grep -qx 'already up to date' "$T/out" || fail "second run: $(< "$T/out")"
  [[ "$(tree_hash)" == "$before" ]] || fail "the second run changed files"
}

# Everything git tracks for a project must be in deploy.py's list.
deploy_is_complete() {
  local file
  deploy
  expect_rc 0
  while IFS= read -r file; do
    case "$file" in scripts/deploy.sh|scripts/lib/deploy.py) continue ;; esac
    [[ -f "$T/proj/$file" ]] || fail "not deployed: $file"
  done < <(cd -- "$REPO" && find .claude/agents .claude/hooks .claude/skills scripts docs -type f \
    -not -name '*.pyc')
}

deploy_merges() {
  mkdir -- "$T/proj/.claude"
  printf '%s\n' '{"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Write", "hooks": []}]}}' \
    > "$T/proj/.claude/settings.json"
  printf 'node_modules' > "$T/proj/.gitignore"
  deploy
  expect_rc 0
  "$PY" -I -c '
import json, sys
data = json.load(open(sys.argv[1]))
hooks = data["hooks"]["PreToolUse"]
assert data["model"] == "opus" and len(hooks) == 2 and hooks[0]["matcher"] == "Write"
assert "pre-bash-guard.sh" in hooks[1]["hooks"][0]["command"]
' "$T/proj/.claude/settings.json" || fail "settings: $(< "$T/proj/.claude/settings.json")"
  [[ "$(head -n 2 "$T/proj/.gitignore" | tr '\n' ' ')" == "node_modules .env " ]] \
    || fail ".gitignore: $(< "$T/proj/.gitignore")"
}

# In .gitignore the last match wins, so .env.* must not land after !.env.example.
deploy_keeps_env_example() {
  git init -q "$T/proj"
  printf '%s\n' '.env' '!.env.example' > "$T/proj/.gitignore"
  deploy
  expect_rc 0
  git -C "$T/proj" check-ignore -q .env.production || fail ".env.production is not ignored"
  ! git -C "$T/proj" check-ignore -q .env.example || fail ".env.example is ignored"
  deploy
  grep -qx 'already up to date' "$T/out" || fail "second run: $(< "$T/out")"
}

# deploy_updates_matcher OLD: an earlier version registered the hook for fewer tools.
deploy_updates_matcher() {
  mkdir -- "$T/proj/.claude"
  sed "s/\"matcher\": .*/\"matcher\": \"$1\",/" "$REPO/.claude/settings.json" > "$T/proj/.claude/settings.json"
  deploy
  expect_rc 0
  cmp -s -- "$REPO/.claude/settings.json" "$T/proj/.claude/settings.json" \
    || fail "settings: $(< "$T/proj/.claude/settings.json")"
}

# blocked SETUP_COMMAND: deploy stops, names the problem, and writes nothing.
blocked() {
  (cd -- "$T/proj" && bash -c "$1")
  local before
  before="$(tree_hash)"
  deploy
  expect_rc 1
  [[ "$(tree_hash)" == "$before" ]] || fail "files changed"
  grep -qF -- "$2" "$T/err" || fail "stderr: $(< "$T/err")"
}

deploy_update() {
  deploy
  expect_rc 0
  # Pretend an older version was deployed: change a file and its recorded hash.
  printf 'old\n' > "$T/proj/scripts/setup.sh"
  local manifest="$T/proj/.claude/security-team.sha256" hash
  hash="$(sha256sum < "$T/proj/scripts/setup.sh")"
  sed "s#^.*  scripts/setup.sh\$#${hash%% *}  scripts/setup.sh#" "$manifest" > "$T/manifest"
  cp -- "$T/manifest" "$manifest"
  deploy
  expect_rc 0
  cmp -s -- "$REPO/scripts/setup.sh" "$T/proj/scripts/setup.sh" || fail "setup.sh was not updated"
  printf 'edited\n' >> "$T/proj/scripts/setup.sh"
  deploy
  expect_rc 1
  grep -q 'scripts/setup.sh' "$T/err" || fail "an edited file was not reported"
}

deploy_dry_run() {
  deploy --dry-run
  expect_rc 0
  grep -q '^would write .claude/agents/security-lead.md$' "$T/out" || fail "out: $(< "$T/out")"
  [[ -z "$(ls -A -- "$T/proj")" ]] || fail "dry run wrote files"
}

deploy_usage() {
  run bash "$REPO/scripts/deploy.sh"
  expect_rc 2
  run bash "$REPO/scripts/deploy.sh" --target "$REPO"
  expect_rc 2
  deploy --bogus
  expect_rc 2
}

# --- cases ------------------------------------------------------------------

run_test "firestore: a public write to everything is critical" firestore \
  "public-write:CRITICAL:5 public-read:HIGH:5" 'match /{x=**} {' 'allow read, write: if true; }'
run_test "firestore: allow with no condition is public" firestore "public-write:CRITICAL:4" \
  'match /a/{id} { allow create; }'
run_test "firestore: a public read of one collection is medium" firestore "public-read:MEDIUM:4" \
  'match /posts/{id} { allow get, list: if (true); }'
run_test "firestore: test mode is reported" firestore "public-write:CRITICAL:4 public-read:HIGH:4" \
  'match /{x=**} { allow read, write: if request.time < timestamp.date(2027, 1, 1); }'
run_test "firestore: any signed-in user is reported" firestore "any-user-write:MEDIUM:4" \
  'match /a/{id} { allow write: if request.auth != null; }'
run_test "firestore: an ownership check passes" firestore "" \
  'match /a/{id} { allow read, write: if request.auth != null && request.auth.uid == id; }'
run_test "firestore: an expiry combined with an owner check passes" firestore "" \
  'match /a/{id} { allow read: if request.time < resource.data.end && request.auth.uid == id; }'
run_test "firestore: deny and commented-out rules pass" firestore "" \
  'match /a/{id} { allow read: if false; // allow write: if true;' '/* allow write; */ }'
run_test "rtdb: a public root is critical, with line numbers" rtdb \
  "public-read:HIGH:2 public-write:CRITICAL:3" $'{"rules": { // open\n".read": true,\n".write": "true"}}'
# shellcheck disable=SC2016  # $id is a Firebase wildcard
run_test "rtdb: nested rules are read" rtdb "any-user-write:MEDIUM:1" \
  '{"rules": {".read": false, "a": {"$id": {".write": "auth != null"}}}}'
while IFS='|' read -r label first; do
  run_test "rtdb: the line is right after $label" rtdb "public-write:CRITICAL:2" "$first"$'\n"z": {".write": true}}}'
done <<'CASES'
a repeated key|{"rules": {"a": {".read": false, ".read": false},
a key outside rules|{"x": {".read": true}, "rules": {
a key inside a list|{"rules": {"a": [{".read": false}],
a string that looks like a key|{"rules": {"a": {".validate": "x == \".read\": 1"},
CASES
run_test "rtdb: a key that looks tagged does not stop the scan" rtdb "public-write:CRITICAL:1" \
  '{"rules": {"a": {".read@x": true, ".write": true}}}'
run_test "rtdb: a repeated key does not hide an open rule" rtdb "public-write:CRITICAL:1" \
  '{"rules": {"a": {".write": true, ".write": false}}}'
run_test "rtdb: a rules file named in firebase.json is read" rtdb_named_in_config
run_test "hosting: missing headers are low" hosting "hosting-headers:LOW:1" '{"hosting": {"public": "dist"}}'
run_test "hosting: publishing the project root is high" hosting \
  "hosting-headers:LOW:1 hosting-public-root:HIGH:1" '{"hosting": {"public": "./"}}'
run_test "hosting: a full header set passes" hosting "" \
  '{"hosting": [{"public": "dist", "headers": [{"source": "**", "headers": [{"key": "Content-Security-Policy", "value": "frame-ancestors none"}, {"key": "X-Content-Type-Options", "value": "nosniff"}]}]}]}'
run_test "firebase: broken JSON is an error, not a pass" unreadable database.rules.json '{"rules": '
run_test "firebase: unbalanced rules are an error, not a pass" unreadable firestore.rules \
  'service cloud.firestore { match /a/{id} { allow read: if false; }'
for cond in 'true || request.auth != null' 'request.auth != null || (true)' '1 == 1' '!false' \
  '!(1 != 1)' 'true && !false' 'resource.data.a == "x" || true'; do
  run_test "firestore: always true is public: $cond" firestore "public-write:CRITICAL:4" \
    "match /a/{id} { allow write: if $cond; }"
done
for cond in 'request.time <= timestamp.date(2099, 1, 1)' 'timestamp.date(2099, 1, 1) > request.time' \
  'timestamp.date(2099, 1, 1) >= request.time || request.auth != null'; do
  run_test "firestore: open until a date: $cond" firestore "public-write:CRITICAL:4" \
    "match /a/{id} { allow write: if $cond; }"
done
for cond in 'request.auth.uid != ""' 'null != request.auth' 'request.auth != null && request.auth.uid != null' \
  'request.auth != null || request.auth.uid == id' \
  'request.auth != null && request.time < timestamp.date(2099, 1, 1)'; do
  run_test "firestore: any signed-in user: $cond" firestore "any-user-write:MEDIUM:4" \
    "match /a/{id} { allow write: if $cond; }"
done
for cond in 'true && request.auth.uid == id' '!true' '1 == 2' 'false || request.auth.uid == id' \
  'isOwner(id, true || false)' 'resource.data.a == " || true || "' '(request.auth.uid == id) && (true || false)' \
  'request.auth.uid == id ? true : false || true' '!(request.auth.uid == id)' ')(' ; do
  run_test "firestore: not open: $cond" firestore "" "match /a/{id} { allow write: if $cond; }"
done
for text in 'a{1,2}' '[{]' 'a;}' 'allow read; ok' "it's // {" 'a\"}'; do
  run_test "firestore: a string is not syntax: $text" firestore "public-write:CRITICAL:6" \
    "function ok(x) { return x.matches(\"$text\"); }" \
    "match /a/{id} { allow write: if ok(id) && id != \"$text\"; }" \
    'match /b/{id} { allow write: if true; }'
done
run_test "rtdb: always true is public" rtdb "public-write:CRITICAL:1" \
  '{"rules": {"a": {".write": "auth !== null || true"}}}'
run_test "rtdb: strict comparison with null is any signed-in user" rtdb "any-user-write:MEDIUM:1" \
  '{"rules": {"a": {".write": "auth !== null"}}}'
run_test "rtdb: a string in a condition is not syntax" rtdb "" \
  "{\"rules\": {\"a\": {\".write\": \"data.val() == ' || true || '\"}}}"
run_test "firebase: a Firestore rules file is found by its name in firebase.json" named_rules firestore cloud.firestore
run_test "firebase: a Storage rules file is found by its name in firebase.json" named_rules storage firebase.storage
run_test "firebase: a rules file that does not exist is an error" bad_rules_path gone.rules
run_test "firebase: a rules path outside the project is an error" bad_rules_path ../outside.rules
if [[ "${OSTYPE:-}" != msys* && "${OSTYPE:-}" != cygwin* ]]; then
  run_test "firebase: a rules link to outside the project is an error" bad_rules_path link.rules
fi
run_test "firebase: diff mode knows a changed rules file from an unchanged firebase.json" diff_reads_unchanged_config
run_test "firebase: a condition nested too deep is an error, not a crash" unreadable firestore.rules \
  "service cloud.firestore { match /a/{id} { allow write: if $(printf '!(%.0s' {1..3000})true$(printf ')%.0s' {1..3000}); } }"
run_test "hosting: headers on one path do not cover the site" hosting "hosting-headers:LOW:1" \
  '{"hosting": {"public": "dist", "headers": [{"source": "/admin/**", "headers": [{"key": "Content-Security-Policy", "value": "frame-ancestors none"}, {"key": "X-Content-Type-Options", "value": "nosniff"}]}]}}'
run_test "hosting: a source that is not text is not site-wide" hosting "hosting-headers:LOW:1" \
  '{"hosting": {"public": "dist", "headers": [{"source": ["**"], "headers": []}]}}'
for bad_path in 'a\u0000b' '\ud800'; do
  run_test "firebase: a rules path that cannot be a file name is an error: $bad_path" unreadable firebase.json \
    "{\"firestore\": {\"rules\": \"$bad_path\"}}"
done
run_test "secret: a Supabase service_role key is found" supabase_jwt "supabase-service-key:HIGH:1" supabase service_role
run_test "secret: a Supabase anon key passes" supabase_jwt "" supabase anon
run_test "secret: the public key of a local Supabase passes" supabase_jwt "" supabase-demo service_role
run_test "secret: near matches do not stall the scan" near_matches_are_fast
run_test "secret: a Supabase secret key is found" secret "supabase-secret-key:HIGH:2" "sb_""secret_$(printf 'a1B2%.0s' {1..8})"
run_test "secret: a token is found and never printed" secret "github-token:HIGH:2" "$TOKEN"
run_test "secret: a database URL with a password" secret "database-url:HIGH:2" 'postgres:''//app:hunter22@db.internal/x'
run_test "secret: a local database URL passes" secret "" "postgres://app:hunter22@localhost/x"
run_test "secret: a hard-coded password is medium" secret "assigned-secret:MEDIUM:2" 'const pass''word = "s3cretvalue99x"'
run_test "secret: a value read from the environment passes" secret "" 'const password = process.env.DB_PASSWORD'
# Samples are joined at run time so this file holds no key-shaped string.
hex="$(printf '0a1b2c3d%.0s' {1..6})"
for sample in "elevenlabs-key sk _$hex" "groq-key gsk _$hex" "huggingface-token hf _$hex" \
  "replicate-token r8 _$hex" "xai-key xai -$hex" "sendgrid-key SG .${hex:0:22}.${hex:0:43}" \
  "stripe-webhook-secret whsec _${hex:0:32}" "twilio-auth-token TWILIO _AUTH_TOKEN=${hex:0:32}" \
  "google-oauth-secret GOCSPX -${hex:0:28}" "gitlab-token glpat -${hex:0:20}" "npm-token npm _${hex:0:36}" \
  "supabase-access-token sbp _${hex:0:40}" "slack-webhook https ://hooks.slack.com/services/T0AAAAAAA/B0AAAAAAA/${hex:0:24}"; do
  read -r rule head rest <<< "$sample"
  want="$rule:HIGH:2"
  if [[ "$rule" == twilio* ]]; then want+=" unquoted-secret:MEDIUM:2"; fi
  run_test "secret: $rule is found" secret "$want" "$head$rest"
done
for line in "DB_PASS""WORD=Tr0ub4dorAnd3xtra" "export JWT_SEC""RET=Tr0ub4dor/And+3xtra=" "ENV API_""KEY Tr0ub4dorAnd3xtra" \
  "  db_pass""word: Tr0ub4dorAnd3xtra"; do
  run_test "secret: unquoted: ${line%%[=: ]*}" secret "unquoted-secret:MEDIUM:2" "$line"
done
# shellcheck disable=SC2016  # the $ signs are part of the scanned text
for line in 'DB_PASSWORD=' 'DB_PASSWORD=${DB_PASSWORD_V2_prod}' 'DB_PASSWORD=your-password-123' \
  'SECRET_FILE=config/app-v2-settings' 'API_KEY=/run/secrets/api_key_v2' 'password: hashPassword12(input),' \
  'token = parse_token_v2_from_request'; do
  run_test "secret: not a password: $line" secret "" "$line"
done
run_test "secret: found at the end of a large file, and a file too big to scan is an error" large_file
run_test "secret: found in a file with a NUL byte" nul_byte_file
run_test "env files are found by name, and example files are not" env_file_names
run_test "history finds an env file that was deleted" history_finds_a_deleted_env_file

run_test "firestore: a function that is always true is public" firestore "public-write:CRITICAL:5" \
  'function ok() { return true; }' 'match /a/{id} { allow write: if ok(); }'
run_test "firestore: a function defined after its use, calling another" firestore "any-user-write:HIGH:4" \
  'match /{x=**} { allow write: if a(); }' 'function a() { let u = 1; return b(); }' \
  'function b() { return request.auth != null; }'
run_test "firestore: a function that is always false, negated" firestore "public-write:CRITICAL:5" \
  'function no() { return false }' 'match /a/{id} { allow write: if !no() || request.auth.uid == id; }'
run_test "firestore: the nearest function of that name is used" firestore "public-write:CRITICAL:6" \
  'function ok() { return false; }' 'match /a/{id} { allow write: if ok(); }' \
  'match /b/{id} { function ok() { return true; } allow write: if ok(); }'
run_test "firestore: a function out of scope is not used" firestore "" \
  'match /a/{id} { function ok() { return true; } }' 'match /b/{id} { allow write: if ok(); }'
run_test "firestore: a function that checks the owner passes" firestore "" \
  'function own(id) { return request.auth.uid == id; }' 'match /a/{id} { allow write: if own(id) && (own(id) || true); }'
run_test "firestore: a call that is only part of the condition is not the condition" firestore "" \
  'function ok(x) { return true; }' 'match /a/{id} { allow write: if ok(id) == ok(resource.data.a); }'
run_test "firebase: a function that calls itself is an error, not a crash" unreadable firestore.rules \
  'service cloud.firestore { function a() { return a(); } match /a/{id} { allow write: if a(); } }'
run_test "firestore: doubled parentheses do not hide an open rule" firestore \
  "public-read:MEDIUM:4" 'match /a/{id} { allow read: if ((true)); }'
run_test "firebase: a rule with no semicolon is an error, not a pass" unreadable firestore.rules \
  'service cloud.firestore { match /a/{id} { allow write: if true } }'
run_test "secret: found far along a long line" long_line
run_test "secret: found in a UTF-16 file" utf16_file
if [[ "${OSTYPE:-}" == linux* ]]; then
  run_test "a file name that is not UTF-8 does not stop the scan" odd_name $'bad\xff.txt'
  run_test "a file name cannot forge a line of output" odd_name $'a\nfull scan: 0 finding(s)'
fi
run_test "history sees a file that .gitattributes hides from diffs" history_ignores_attributes
run_test "diff mode reports only changed files" diff_sees_only_changes
run_test "--pushed checks the feature that was just pushed" pushed_feature
run_test "files git ignores are skipped, and an env file it does not ignore is reported" ignored_files_are_skipped
run_test "history finds a secret that was deleted" history_finds_a_deleted_secret
run_test "history refuses a shallow clone" history_refuses_shallow
run_test "the scan exits 2 outside git and on a bad --base" scan_errors
run_test "the scan and the commit guard use the same secret rules" rules_match_hook

readonly BLOCK_CASES=(
  'https://example.com|["example.com"]'
  'https://EXAMPLE.COM|["example.com"]'
  'https://example.com|["EXAMPLE.COM."]'
  'https://example.com./|["example.com"]'
  'https://www.example.com|["example.com"]'
  'https://staging.example.com|["*.example.com"]'
  'https://a.b.example.com|["*.example.com"]'
  'https://example.com|["*.example.com"]'
  '|["example.com"]'
  'http://staging.test.dev|[]'
  'ftp://staging.test.dev|[]'
  'https://user@staging.test.dev|[]'
  'https://staging.test.dev/?q=1|[]'
  'https://staging.test.dev/#top|[]'
  'javascript:alert(1)|[]'
  'https://example.com|[]'
  'https://staging.test.dev|["*example.com"]'
  'https://staging.test.dev|["exa mple.com"]'
)
for case_row in "${BLOCK_CASES[@]}"; do
  run_test "guard blocks '${case_row%%|*}' with production ${case_row#*|}" guard 2 "${case_row%%|*}" "${case_row#*|}"
done
run_test "guard allows staging.example.com under example.com" guard 0 "https://staging.example.com" '["example.com"]'
run_test "guard allows http://localhost:3000" guard 0 "http://localhost:3000" '["example.com"]'
run_test "guard allows localhost with no production domains" guard 0 "http://localhost:3000" '[]'
run_test "guard rejects a malformed or missing config" guard_malformed_config

run_test "setup asks again when staging is a production host" setup_answers \
  '\nexample.com\nhttps://www.example.com\nhttps://staging.example.com\n\n\n\n\n\n\n\n\n\n' \
  "https://staging.example.com"
run_test "setup refuses a staging URL when no production domain is listed" setup_needs_production
run_test "setup turns on database and firebase_gcp when it finds their files" setup_detects_modules

run_test "deploy asks about the guard, lists the changes, and writes only after a yes" deploy_asks
run_test "deploy turns the guard on and off and keeps the choice" deploy_guard_choice
run_test "deploy to an empty project works and a second run changes nothing" deploy_fresh
run_test "deploy copies every agent, hook, skill, script, and doc" deploy_is_complete
run_test "deploy adds to settings.json and .gitignore and keeps what was there" deploy_merges
run_test "deploy does not make git ignore .env.example" deploy_keeps_env_example
for old in "Bash|PowerShell" "Bash|Monitor|PowerShell"; do
  run_test "deploy updates the hook entry of an earlier version: $old" deploy_updates_matcher "$old"
done
run_test "deploy stops at a file the project already has" blocked \
  'mkdir scripts && echo mine > scripts/setup.sh' "scripts/setup.sh"
run_test "deploy stops at settings.json it cannot parse" blocked \
  'mkdir .claude && echo "{ // x" > .claude/settings.json' "not valid JSON"
if [[ "${OSTYPE:-}" != msys* && "${OSTYPE:-}" != cygwin* ]]; then
  run_test "deploy does not write through a symlink" blocked \
    'mkdir ../outside && ln -s ../outside scripts' "symlink"
fi
run_test "deploy updates an old file but never an edited one" deploy_update
run_test "deploy --dry-run writes nothing" deploy_dry_run
run_test "deploy rejects bad arguments and its own repo" deploy_usage

scripts_lint() {
  local file
  while IFS= read -r file; do
    bash -n "$file" || fail "$file does not parse"
    ! grep -nE '(^|[;&|[:space:]])eval([[:space:]]|$)' -- "$file" | grep -vE '^[0-9]+:[[:space:]]*#' \
      || fail "eval in $file"
    ! grep -q $'\r' -- "$file" || fail "CRLF in $file"
  done < <(find "$REPO/scripts" "$REPO/.claude" "$REPO/tests" -name '*.sh')
}
run_test "every .sh file parses and follows the shell rules" scripts_lint

printf '\n%d passed, %d failed\n' "$passed" "$failed"
(( failed == 0 ))
