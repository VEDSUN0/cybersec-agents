#!/usr/bin/env bash
# Hermetic tests for scripts/. No network, no installs.
# Real scanners and package managers are removed from PATH; each test gets
# its own temp dir with logging stubs in $T/bin.
set -euo pipefail
export LC_ALL=C

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly REPO
readonly SETUP="$REPO/scripts/setup.sh"
readonly RUN_SCANS="$REPO/scripts/run-scans.sh"
readonly INSTALL="$REPO/scripts/install-scanners.sh"
readonly FAKE_TOOLS=(gitleaks semgrep trivy nuclei docker brew pipx go npm scoop)

SUITE_TMP="$(mktemp -d)"
readonly SUITE_TMP
trap 'rm -rf -- "$SUITE_TMP"' EXIT

passed=0
failed=0
T=""
PY=""
RC=0

# --- hermetic PATH ----------------------------------------------------------

dir_has_fake_tool() {
  local tool ext
  for tool in "${FAKE_TOOLS[@]}"; do
    for ext in "" .exe .cmd .bat; do
      if [[ -f "$1/$tool$ext" ]]; then return 0; fi
    done
  done
  return 1
}

# mirror_without_fake_tools DIR N: link every entry of DIR except the fake
# tools into a new dir. On Linux, apt puts pipx, go, npm, and docker in
# /usr/bin next to bash, so dropping the whole dir is not an option.
mirror_without_fake_tools() {
  local mirror="$SUITE_TMP/path/$2" entry name tool skip
  mkdir -p -- "$mirror"
  for entry in "$1"/*; do
    name="${entry##*/}"
    skip=0
    for tool in "${FAKE_TOOLS[@]}"; do
      case "$name" in "$tool"|"$tool".exe|"$tool".cmd|"$tool".bat) skip=1 ;; esac
    done
    (( skip == 0 )) && ln -s -- "$entry" "$mirror/$name"
  done
  printf '%s' "$mirror"
}

build_base_path() {
  local dir dirs=() out="" n=0
  IFS=':' read -r -a dirs <<< "$PATH"
  for dir in "${dirs[@]}"; do
    [[ -n "$dir" && -d "$dir" ]] || continue
    if dir_has_fake_tool "$dir"; then
      n=$((n + 1))
      dir="$(mirror_without_fake_tools "$dir" "$n")"
    fi
    out+="${out:+:}$dir"
  done
  printf '%s' "$out"
}

BASE_PATH="$(build_base_path)"
readonly BASE_PATH

for tool in bash git; do
  PATH="$BASE_PATH" command -v "$tool" > /dev/null \
    || { printf 'error: %s is not on PATH once scanner dirs are removed\n' "$tool" >&2; exit 1; }
done
for cand in python3 python; do
  if PATH="$BASE_PATH" "$cand" -I -c 'import json' > /dev/null 2>&1; then PY="$cand"; break; fi
done
[[ -n "$PY" ]] || { printf 'error: no working python on the hermetic PATH\n' >&2; exit 1; }

# One stub for every fake tool. It logs "name args" to $STUB_LOG, copies
# $STUB_DIR/<name>.fixture to the report path it was given, and exits with
# the code in $STUB_DIR/<name>.exit (default 0).
cat > "$SUITE_TMP/stub" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
name="${0##*/}"
printf '%s' "$name" >> "$STUB_LOG"
printf ' %s' "$@" >> "$STUB_LOG"
printf '\n' >> "$STUB_LOG"
pwd -P > "$STUB_DIR/$name.cwd"
if [[ "$name" == "gitleaks" && "${1:-}" == "dir" ]]; then
  (cd -- "$2" && find . -type f | sort) > "$STUB_DIR/gitleaks.files"
fi
out=""
while (( $# > 0 )); do
  case "$1" in --report-path|--output|-o) out="$2"; shift ;; esac
  shift
done
if [[ -n "$out" && -f "$STUB_DIR/$name.fixture" ]]; then
  cp -- "$STUB_DIR/$name.fixture" "$out"
fi
while [[ -f "$STUB_DIR/$name.hold" ]]; do sleep 0.1; done
code=0
if [[ -f "$STUB_DIR/$name.exit" ]]; then code="$(< "$STUB_DIR/$name.exit")"; fi
exit "$code"
EOF
chmod +x -- "$SUITE_TMP/stub"

# --- helpers (run inside a test's subshell) ---------------------------------

fail() { printf 'assertion failed: %s\n' "$1" >&2; exit 1; }

# stub NAME [FIXTURE_TEXT [EXIT_CODE]]
stub() {
  cp -- "$SUITE_TMP/stub" "$T/bin/$1"
  if [[ -n "${2:-}" ]]; then printf '%s\n' "$2" > "$T/bin/$1.fixture"; fi
  if [[ -n "${3:-}" ]]; then printf '%s\n' "$3" > "$T/bin/$1.exit"; fi
}

# run CMD...: RC gets the exit code; stdout and stderr go to $T/out and $T/err.
run() {
  RC=0
  "$@" > "$T/out" 2> "$T/err" || RC=$?
}

expect_rc() {
  [[ "$RC" == "$1" ]] || fail "exit code $RC, want $1; stderr: $(< "$T/err")"
}

# write_config FILE STAGING_URL PROD_FLOW_LIST [STACKS_FLOW_LIST] [AI_LLM]
write_config() {
  cat > "$1" <<EOF
project:
  name: "test-app"
  detected_stacks: ${4:-[]}
  production_domains: $3
  staging_url: "$2"

modules:
  ai_llm: ${5:-false}
EOF
}

# json_get FILE DOTTED.PATH: print the value (strings raw, others as JSON).
json_get() {
  "$PY" -I -c '
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
for key in sys.argv[2].split("."):
    value = value[int(key)] if isinstance(value, list) else value[key]
print(value if isinstance(value, str) else json.dumps(value, sort_keys=True))
' "$1" "$2"
}

expect_json() {
  local got
  got="$(json_get "$1" "$2")"
  [[ "$got" == "$3" ]] || fail "$2 is $got, want $3"
}

# The one report directory a run created.
report_dir() {
  local dirs=("$T"/proj/.security-reports/*/)
  (( ${#dirs[@]} == 1 )) && [[ -d "${dirs[0]}" ]] || fail "want exactly one report dir"
  printf '%s' "${dirs[0]%/}"
}

expect_no_calls() {
  [[ ! -s "$T/calls.log" ]] || fail "unexpected tool calls: $(< "$T/calls.log")"
}

# A git repo with c.txt committed and unchanged, a.txt changed, b.txt untracked.
make_repo() {
  mkdir -- "$T/proj"
  git -C "$T/proj" init -q
  git -C "$T/proj" config user.email test@example.com
  git -C "$T/proj" config user.name test
  printf 'security-config.yaml\n.security-reports/\n' > "$T/proj/.gitignore"
  printf 'one\n' > "$T/proj/a.txt"
  printf 'same\n' > "$T/proj/c.txt"
  git -C "$T/proj" add -A
  git -C "$T/proj" commit -q -m init
  printf 'two\n' >> "$T/proj/a.txt"
  printf 'new\n' > "$T/proj/b.txt"
  write_config "$T/proj/security-config.yaml" "" "[]" '["js_ts"]'
}

# --- runner -----------------------------------------------------------------

# run_test NAME FUNCTION [ARG...]
run_test() {
  local name="$1" rc
  shift
  T="$(mktemp -d "$SUITE_TMP/t.XXXXXX")"
  mkdir -- "$T/bin" "$T/home"
  : > "$T/calls.log"
  set +e
  (
    set -euo pipefail
    export PATH="$T/bin:$BASE_PATH" HOME="$T/home" STUB_LOG="$T/calls.log" STUB_DIR="$T/bin"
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

# --- staging guard ----------------------------------------------------------

staging_blocked() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "$1" "$2"
  stub nuclei
  stub docker
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 2
  grep -q '^error: staging guard: ' "$T/err" || fail "no staging guard error: $(< "$T/err")"
  expect_no_calls
  [[ ! -e "$T/proj/.security-reports" ]] || fail ".security-reports was created"
}

staging_allowed_runs_nuclei() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "https://staging.example.com" '["example.com"]'
  stub nuclei
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 0
  grep -qxE '^nuclei -u https://staging\.example\.com -jsonl -o [^ ]+/nuclei\.jsonl -silent -etags dos,fuzz -es info -rate-limit 50 -disable-update-check -omit-raw -omit-template$' "$T/calls.log" \
    || fail "nuclei call: $(< "$T/calls.log")"
  expect_json "$(report_dir)/summary.json" scanners.nuclei.status passed
  expect_json "$(report_dir)/summary.json" scanners.zap.status skipped
}

# staging_allowed_no_tools URL PROD_FLOW
staging_allowed_no_tools() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "$1" "$2"
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 0
  local summary
  summary="$(report_dir)/summary.json"
  expect_json "$summary" mode staging
  expect_json "$summary" scanners.nuclei.status skipped
  expect_json "$summary" scanners.zap.status skipped
  expect_json "$summary" scanners.zap.reason "not installed"
  expect_json "$summary" totals '{"CRITICAL": 0, "HIGH": 0, "LOW": 0, "MEDIUM": 0}'
  expect_json "$summary" exit_code 0
}

# example_config STAGING_URL WANT_RC: the shipped example, block-list format.
example_config() {
  mkdir -- "$T/proj"
  sed "s#https://staging.example-test.net#$1#" "$REPO/security-config.example.yaml" \
    > "$T/proj/security-config.yaml"
  stub nuclei
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc "$2"
}

# A list item under a key that already has a value is malformed. Reading
# production_domains as [] here would let staging hit production.
staging_orphan_list_item() {
  mkdir -- "$T/proj"
  cat > "$T/proj/security-config.yaml" <<'EOF'
project:
  name: "x"
  detected_stacks: []
  production_domains: []
    - "example.com"
  staging_url: "https://example.com"
EOF
  stub nuclei
  stub docker
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 2
  expect_no_calls
  [[ ! -e "$T/proj/.security-reports" ]] || fail ".security-reports was created"
}

staging_zap_skipped_when_docker_down() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "https://staging.example.com" '["example.com"]'
  stub nuclei
  stub docker "" 1
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 0
  expect_json "$(report_dir)/summary.json" scanners.zap.status skipped
  expect_json "$(report_dir)/summary.json" scanners.zap.reason "docker is installed but not running or not reachable"
  ! grep -q '^docker run' "$T/calls.log" || fail "docker run was called: $(< "$T/calls.log")"
}

staging_rate_limit_reaches_nuclei() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "https://staging.example.com" '["example.com"]'
  stub nuclei
  run bash "$RUN_SCANS" --mode staging --target "$T/proj" --rate-limit 7
  expect_rc 0
  grep -qE -- ' -rate-limit 7 ' "$T/calls.log" || fail "nuclei call: $(< "$T/calls.log")"
}

# nuclei copies the HTTP exchange into its report; an exposed .env would put
# its secrets there. Seen with real nuclei 3.11.1 on an exposed .env file.
staging_nuclei_report_redacted() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "https://staging.example.com" '["example.com"]'
  local secret="FAKE-ENV-SECRET-41c2"
  stub nuclei '{"template-id": "generic-env", "info": {"severity": "high"}, "matched-at": "https://staging.example.com/.env", "request": "GET /.env", "response": "HTTP/1.1 200 OK\r\n\r\nDB_PASSWORD='"$secret"'", "curl-command": "curl '"$secret"'", "extracted-results": ["'"$secret"'"]}'
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 1
  expect_json "$(report_dir)/summary.json" scanners.nuclei.counts.HIGH 1
  expect_json "$(report_dir)/nuclei.jsonl" template-id generic-env
  ! grep -rqF -- "$secret" "$T/proj/.security-reports" || fail "secret value found in reports"
}

# ZAP alert instances carry response evidence. Checked through summarize.py,
# since the ZAP container cannot be stubbed through docker's argv.
zap_report_redacted() {
  local secret="FAKE-ZAP-SECRET-9d01"
  printf '%s\n' '{"site": [{"alerts": [{"riskcode": "3", "otherinfo": "'"$secret"'", "instances": [{"uri": "https://staging.example.com/", "evidence": "'"$secret"'", "otherinfo": "'"$secret"'"}]}]}]}' > "$T/raw.json"
  run "$PY" -I "$REPO/scripts/lib/summarize.py" import zap "$T/raw.json" "$T/zap.json"
  expect_rc 0
  [[ "$(< "$T/out")" == "0 1 0 0" ]] || fail "counts: $(< "$T/out")"
  expect_json "$T/zap.json" site.0.alerts.0.instances.0.uri "https://staging.example.com/"
  ! grep -qF -- "$secret" "$T/zap.json" || fail "secret value found in zap.json"
}

# A run stopped before summary.json exists must not leave a partial report.
interrupted_run_leaves_no_report() {
  make_repo
  stub gitleaks '[]'
  : > "$T/bin/gitleaks.hold"
  bash "$RUN_SCANS" --mode diff --target "$T/proj" > "$T/out" 2> "$T/err" &
  local pid=$! i
  for (( i = 0; i < 200; i++ )); do
    if grep -q '^gitleaks ' "$T/calls.log" 2> /dev/null; then break; fi
    sleep 0.1
  done
  grep -q '^gitleaks ' "$T/calls.log" || fail "gitleaks never started"
  [[ -n "$(ls -A -- "$T/proj/.security-reports")" ]] || fail "no report dir while running"
  kill -TERM "$pid"
  wait "$pid" || true
  rm -f -- "$T/bin/gitleaks.hold"
  sleep 0.3
  [[ -z "$(ls -A -- "$T/proj/.security-reports")" ]] \
    || fail "partial report left: $(ls -A -- "$T/proj/.security-reports")"
}

# --- setup.sh ---------------------------------------------------------------

# setup_answers ANSWERS WANT_STAGING WANT_PROD_LINE [WANT_STDERR]
setup_answers() {
  mkdir -- "$T/proj"
  RC=0
  printf '%b' "$1" | bash "$SETUP" --target "$T/proj" > "$T/out" 2> "$T/err" || RC=$?
  expect_rc 0
  grep -qxF "  staging_url: \"$2\"" "$T/proj/security-config.yaml" || fail "staging_url: $(grep staging_url "$T/proj/security-config.yaml")"
  grep -qxF "  production_domains: $3" "$T/proj/security-config.yaml" || fail "production_domains line"
  if [[ -n "${4:-}" ]]; then grep -qF -- "$4" "$T/err" || fail "stderr lacks: $4"; fi
  # The generated file must be readable by run-scans.sh, and its staging URL allowed.
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 0
}

# --- diff and full modes ----------------------------------------------------

diff_no_scanners() {
  make_repo
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 0
  local summary id
  summary="$(report_dir)/summary.json"
  expect_json "$summary" schema_version 1
  expect_json "$summary" mode diff
  expect_json "$summary" fail_on HIGH
  for id in gitleaks semgrep trivy; do
    expect_json "$summary" "scanners.$id.status" skipped
    expect_json "$summary" "scanners.$id.report" null
  done
  expect_json "$summary" totals '{"CRITICAL": 0, "HIGH": 0, "LOW": 0, "MEDIUM": 0}'
  expect_json "$summary" exit_code 0
}

diff_findings() {
  make_repo
  stub gitleaks '[{"RuleID": "generic-api-key", "File": "b.txt", "Secret": "REDACTED"}]'
  stub semgrep '{"results": [], "errors": []}'
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 1
  local summary
  summary="$(report_dir)/summary.json"
  expect_json "$summary" scanners.gitleaks.status findings
  expect_json "$summary" scanners.gitleaks.counts.HIGH 1
  expect_json "$summary" scanners.gitleaks.report gitleaks.json
  expect_json "$summary" scanners.semgrep.status passed
  expect_json "$summary" scanners.trivy.status skipped
  expect_json "$summary" totals '{"CRITICAL": 0, "HIGH": 1, "LOW": 0, "MEDIUM": 0}'
  expect_json "$summary" exit_code 1
  [[ -f "$(report_dir)/gitleaks.json" ]] || fail "gitleaks.json not saved"
  grep -q -- '--redact' "$T/calls.log" || fail "gitleaks ran without --redact"
  # Only the changed and untracked files were scanned.
  [[ "$(tr '\n' ' ' < "$T/bin/gitleaks.files")" == "./a.txt ./b.txt " ]] \
    || fail "scanned files: $(< "$T/bin/gitleaks.files")"
}

diff_semgrep_redacted() {
  make_repo
  local secret="FAKE-SECRET-7f3a9c"
  stub semgrep '{"results": [{"check_id": "hardcoded-key", "path": "b.txt", "extra": {"severity": "WARNING", "message": "hardcoded key", "lines": "key = \"'"$secret"'\"", "metavars": {"$KEY": {"abstract_content": "'"$secret"'"}}, "fix": "key = \"'"$secret"'\""}}], "errors": []}'
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 0
  local dir
  dir="$(report_dir)"
  expect_json "$dir/summary.json" scanners.semgrep.status findings
  expect_json "$dir/summary.json" scanners.semgrep.counts.MEDIUM 1
  expect_json "$dir/semgrep.json" results.0.check_id hardcoded-key
  ! grep -rqF -- "$secret" "$T/proj/.security-reports" || fail "secret value found in reports"
  run bash "$RUN_SCANS" --mode diff --target "$T/proj" --fail-on MEDIUM
  expect_rc 1
}

# diff_scanner_error FIXTURE EXIT_CODE
diff_scanner_error() {
  make_repo
  stub trivy "$1" "$2"
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 1
  expect_json "$(report_dir)/summary.json" scanners.trivy.status error
  expect_json "$(report_dir)/summary.json" exit_code 1
}

diff_no_changes() {
  make_repo
  git -C "$T/proj" add -A
  git -C "$T/proj" commit -q -m more
  stub gitleaks '[]'
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 0
  expect_json "$(report_dir)/summary.json" scanners.gitleaks.status skipped
  expect_json "$(report_dir)/summary.json" scanners.gitleaks.reason "no changed files"
  expect_no_calls
}

diff_not_git() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "" "[]"
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 2
}

full_smoke() {
  mkdir -- "$T/proj"
  printf 'hello\n' > "$T/proj/app.js"
  write_config "$T/proj/security-config.yaml" "" "[]" '["js_ts", "docker"]'
  stub semgrep '{"results": [], "errors": []}'
  run bash "$RUN_SCANS" --mode full --target "$T/proj"
  expect_rc 0
  local summary proj
  summary="$(report_dir)/summary.json"
  expect_json "$summary" mode full
  "$PY" -I -c 'import json, sys; ids = sorted(json.load(open(sys.argv[1]))["scanners"]); sys.exit(ids != ["gitleaks", "semgrep", "trivy"])' "$summary" \
    || fail "scanner ids in summary"
  proj="$(cd -- "$T/proj" && pwd -P)"
  # semgrep scans "." from inside the project, so report paths are project-relative.
  grep -qE -- "--config p/owasp-top-ten --config p/security-audit --config p/javascript --config p/typescript --config p/dockerfile \.$" "$T/calls.log" \
    || fail "semgrep call: $(< "$T/calls.log")"
  [[ "$(< "$T/bin/semgrep.cwd")" == "$proj" ]] || fail "semgrep ran in $(< "$T/bin/semgrep.cwd"), want $proj"
}

# usage_error ARG...: run-scans.sh rejects the arguments with exit 2.
usage_error() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "" "[]"
  run bash "$RUN_SCANS" --target "$T/proj" "$@"
  expect_rc 2
  grep -q '^Usage: ' "$T/err" || fail "no usage text: $(< "$T/err")"
}

# --- install-scanners.sh ----------------------------------------------------

stub_managers() {
  local m
  for m in brew pipx go npm scoop; do stub "$m"; done
}

# install_check AI_LLM|none WANT_OPTIONAL_ROWS
install_check() {
  mkdir -- "$T/proj"
  printf 'keep\n' > "$T/home/.profile"
  if [[ "$1" != "none" ]]; then write_config "$T/proj/security-config.yaml" "" "[]" "[]" "$1"; fi
  stub_managers
  local before tool
  before="$(ls -lAR "$T/home")"
  run bash "$INSTALL" --check --target "$T/proj"
  expect_rc 0
  grep -qE '^TOOL +STATUS +VERSION +NEEDED_FOR$' "$T/out" || fail "no table header: $(< "$T/out")"
  for tool in gitleaks semgrep trivy nuclei docker; do
    grep -qE "^$tool +missing " "$T/out" || fail "no missing row for $tool"
  done
  for tool in promptfoo garak; do
    if [[ "$2" == "yes" ]]; then
      grep -qE "^$tool +missing " "$T/out" || fail "no row for $tool"
    else
      ! grep -qE "^$tool " "$T/out" || fail "unexpected row for $tool"
    fi
  done
  expect_no_calls
  [[ "$(ls -lAR "$T/home")" == "$before" ]] || fail "HOME changed"
}

install_check_example_config() {
  mkdir -- "$T/proj"
  cp -- "$REPO/security-config.example.yaml" "$T/proj/security-config.yaml"
  run bash "$INSTALL" --check --target "$T/proj"
  expect_rc 0
  grep -qE '^promptfoo +missing ' "$T/out" || fail "example config has ai_llm: true"
}

install_no_tty_installs_nothing() {
  mkdir -- "$T/proj"
  stub_managers
  RC=0
  bash "$INSTALL" --target "$T/proj" < /dev/null > "$T/out" 2> "$T/err" || RC=$?
  expect_rc 1
  expect_no_calls
}

install_yes_uses_package_manager() {
  mkdir -- "$T/proj"
  stub_managers
  run bash "$INSTALL" --yes --target "$T/proj"
  expect_rc 1
  grep -qE '^(brew|scoop) install gitleaks$' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
  ! grep -q docker "$T/calls.log" || fail "docker must never be installed"
}

# A tool on PATH whose --version fails (Docker Desktop's WSL stub) is broken.
install_check_broken_tool() {
  mkdir -- "$T/proj"
  stub docker "" 1
  run bash "$INSTALL" --check --target "$T/proj"
  expect_rc 0
  grep -qE '^docker +broken ' "$T/out" || fail "docker row: $(grep '^docker' "$T/out")"
}

install_yes_updates_nuclei_templates() {
  mkdir -- "$T/proj"
  stub_managers
  stub nuclei
  run bash "$INSTALL" --yes --target "$T/proj"
  grep -qx 'nuclei -update-templates' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
}

install_no_tty_skips_nuclei_templates() {
  mkdir -- "$T/proj"
  stub_managers
  stub nuclei
  RC=0
  bash "$INSTALL" --target "$T/proj" < /dev/null > "$T/out" 2> "$T/err" || RC=$?
  ! grep -q 'update-templates' "$T/calls.log" || fail "templates updated without consent"
}

# --- repo hygiene -----------------------------------------------------------

shell_files() { find "$REPO" -name .git -prune -o -type f -name '*.sh' -print; }

all_scripts_parse() {
  local file count=0
  while IFS= read -r file; do
    bash -n -- "$file" || fail "bash -n $file"
    count=$((count + 1))
  done < <(shell_files)
  (( count >= 5 )) || fail "found only $count .sh files"
}

no_eval_backticks_or_crlf() {
  local file tick=$'\x60' cr=$'\r'
  while IFS= read -r file; do
    ! grep -nE '(^|[;&|[:space:]])eval([[:space:]]|$)' -- "$file" | grep -vE '^[0-9]+:[[:space:]]*#' \
      || fail "eval in $file"
    ! grep -n -- "$tick" "$file" | grep -vE '^[0-9]+:[[:space:]]*#' \
      || fail "backtick in $file"
    ! grep -q -- "$cr" "$file" || fail "CRLF in $file"
  done < <(shell_files)
}

# --- cases ------------------------------------------------------------------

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
  'https://staging.test.dev|["*example.com"]'
  'https://staging.test.dev|["exa mple.com"]'
)

for case_row in "${BLOCK_CASES[@]}"; do
  url="${case_row%%|*}"
  prod="${case_row#*|}"
  run_test "staging blocks '$url' with production $prod" staging_blocked "$url" "$prod"
done
run_test "staging allows staging.example.com under example.com and runs nuclei on it" staging_allowed_runs_nuclei
run_test "staging allows https://staging.example.com with no scanners installed" \
  staging_allowed_no_tools "https://staging.example.com" '["example.com"]'
run_test "staging allows http://localhost:3000" staging_allowed_no_tools "http://localhost:3000" '["example.com"]'
run_test "staging reads the example config and allows its staging URL" example_config "https://staging.example-test.net" 0
run_test "staging blocks a host under the example config's wildcard entry" example_config "https://a.internal.example.com" 2
run_test "staging rejects a config with a list item under a non-list key" staging_orphan_list_item
run_test "staging skips zap when docker cannot reach a daemon" staging_zap_skipped_when_docker_down
run_test "staging passes --rate-limit to nuclei" staging_rate_limit_reaches_nuclei
run_test "staging drops HTTP request and response bodies from nuclei.jsonl" staging_nuclei_report_redacted
run_test "zap reports drop alert evidence and otherinfo" zap_report_redacted
run_test "a run stopped by SIGTERM leaves no partial report" interrupted_run_leaves_no_report

run_test "setup accepts staging.example.com when production is example.com" setup_answers \
  '\nexample.com\nhttps://staging.example.com\n\n\n\n\n\n\n\n' \
  "https://staging.example.com" '["example.com"]'
run_test "setup rejects www.example.com when production is example.com" setup_answers \
  '\nexample.com\nhttps://www.example.com\nhttps://staging.example.com\n\n\n\n\n\n\n\n' \
  "https://staging.example.com" '["example.com"]' "host www.example.com matches production entry example.com"
run_test "setup accepts *.example.com and rejects a subdomain staging URL" setup_answers \
  '\n*.example.com\nhttps://staging.example.com\nhttps://staging.example-test.net\n\n\n\n\n\n\n\n' \
  "https://staging.example-test.net" '["*.example.com"]' "covered by production entry *.example.com"

run_test "diff with no scanners installed writes a valid summary" diff_no_scanners
run_test "diff reports gitleaks findings, semgrep passed, trivy skipped" diff_findings
run_test "diff strips matched source from semgrep.json" diff_semgrep_redacted
run_test "diff marks a scanner that exits 3 without a report as error" diff_scanner_error "" 3
run_test "diff marks a scanner with an unparseable report as error" diff_scanner_error "not json" 0
run_test "diff with no changed files skips every scanner" diff_no_changes
run_test "diff outside a git repo exits 2" diff_not_git
run_test "full mode writes a summary listing three scanners" full_smoke
run_test "run-scans without --mode exits 2" usage_error
run_test "run-scans rejects an unknown flag" usage_error --mode full --bogus
run_test "run-scans rejects an unknown --fail-on level" usage_error --mode full --fail-on SEVERE
run_test "run-scans rejects a --base that looks like an option" usage_error --mode diff --base --output=x
run_test "run-scans rejects --rate-limit 0" usage_error --mode staging --rate-limit 0
run_test "run-scans rejects --rate-limit 1001" usage_error --mode staging --rate-limit 1001
run_test "run-scans rejects a non-numeric --rate-limit" usage_error --mode staging --rate-limit 5x

run_test "install --check without config lists required tools only and changes nothing" install_check none no
run_test "install --check lists LLM tools when ai_llm is true" install_check true yes
run_test "install --check hides LLM tools when ai_llm is false" install_check false no
run_test "install --check reads the example config" install_check_example_config
run_test "install without a terminal or --yes installs nothing" install_no_tty_installs_nothing
run_test "install --yes uses a package manager and never installs docker" install_yes_uses_package_manager
run_test "install --check marks a tool whose --version fails as broken" install_check_broken_tool
run_test "install --yes updates nuclei templates" install_yes_updates_nuclei_templates
run_test "install without a terminal or --yes leaves nuclei templates alone" install_no_tty_skips_nuclei_templates

run_test "bash -n passes on every .sh file" all_scripts_parse
run_test "no eval, backticks, or CRLF in .sh files" no_eval_backticks_or_crlf

printf '\n%d passed, %d failed\n' "$passed" "$failed"
(( failed == 0 ))
