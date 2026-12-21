#!/usr/bin/env bash
# Hermetic tests for scripts/. No network, no installs.
# Real scanners and package managers are removed from PATH; each test gets
# its own temp dir with logging stubs in $T/bin. Every test also gets stub
# curl and uname, so no test reaches the network and each test picks the
# platform it runs as (Linux x86_64 unless it says otherwise).
set -euo pipefail
export LC_ALL=C

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly REPO
readonly SETUP="$REPO/scripts/setup.sh"
readonly RUN_SCANS="$REPO/scripts/run-scans.sh"
readonly INSTALL="$REPO/scripts/install-scanners.sh"
readonly FAKE_TOOLS=(gitleaks semgrep trivy nuclei docker brew pipx go npm scoop apt-get winget sudo)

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

# dir_holds_bash DIR: DIR holds the bash running these tests. Windows
# System32 holds a bash.exe too (the WSL launcher), but not this one.
dir_holds_bash() { [[ "$1/bash" -ef "$BASH" || "$1/bash.exe" -ef "$BASH" ]]; }

# mirror_without_fake_tools DIR N: link every entry of DIR except the fake
# tools into a new dir. On Linux, apt puts pipx, go, npm, docker, and sudo
# in /usr/bin next to bash, so dropping that dir is not an option.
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
      # Any other dir with a fake tool is dropped whole. On Windows, winget
      # sits in WindowsApps next to app-alias stubs that cannot be copied.
      dir_holds_bash "$dir" || continue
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

# curl stub: logs argv, then copies $STUB_DIR/www/<file name of the URL> to
# the -o path. An unknown name exits 22, like curl -f on a 404.
cat > "$SUITE_TMP/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl' >> "$STUB_LOG"
printf ' %s' "$@" >> "$STUB_LOG"
printf '\n' >> "$STUB_LOG"
out=""
url=""
while (( $# > 0 )); do
  case "$1" in
    -o) out="$2"; shift ;;
    https://*) url="$1" ;;
  esac
  shift
done
name="${url##*/}"
[[ -n "$out" && -n "$name" && -f "$STUB_DIR/www/$name" ]] || exit 22
cp -- "$STUB_DIR/www/$name" "$out"
EOF

# uname stub: -m prints $STUB_DIR/uname.m; anything else prints uname.s.
cat > "$SUITE_TMP/uname" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-m" ]]; then cat -- "$STUB_DIR/uname.m"; else cat -- "$STUB_DIR/uname.s"; fi
EOF
chmod +x -- "$SUITE_TMP/curl" "$SUITE_TMP/uname"

# --- helpers (run inside a test's subshell) ---------------------------------

fail() { printf 'assertion failed: %s\n' "$1" >&2; exit 1; }

# stub NAME [FIXTURE_TEXT [EXIT_CODE]]
stub() {
  cp -- "$SUITE_TMP/stub" "$T/bin/$1"
  if [[ -n "${2:-}" ]]; then printf '%s\n' "$2" > "$T/bin/$1.fixture"; fi
  if [[ -n "${3:-}" ]]; then printf '%s\n' "$3" > "$T/bin/$1.exit"; fi
}

# set_platform KERNEL MACHINE: what the uname stub prints for -s and -m.
set_platform() {
  printf '%s\n' "$1" > "$T/bin/uname.s"
  printf '%s\n' "$2" > "$T/bin/uname.m"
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
  if (( ${#dirs[@]} != 1 )) || [[ ! -d "${dirs[0]}" ]]; then fail "want exactly one report dir"; fi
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
  mkdir -- "$T/bin/www"
  cp -- "$SUITE_TMP/curl" "$SUITE_TMP/uname" "$T/bin/"
  set_platform Linux x86_64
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
  grep -qxE '^nuclei -u https://staging\.example\.com -jsonl -o [^ ]+/nuclei\.jsonl -silent -etags dos,fuzz -es info -rate-limit 50 -disable-update-check -omit-raw -omit-template -disable-redirects$' "$T/calls.log" \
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

# ZAP runs from a digest-pinned image and writes into its own mounted dir.
# The docker stub records the modes of that dir and of the raw dir that holds
# it, then writes the report there, as the container would. No raw output may
# sit under .security-reports, where a killed run would leave it.
staging_zap_pinned_image_and_mount() {
  mkdir -- "$T/proj"
  write_config "$T/proj/security-config.yaml" "https://staging.example.com" '["example.com"]'
  cat > "$T/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'docker' >> "$STUB_LOG"
printf ' %s' "$@" >> "$STUB_LOG"
printf '\n' >> "$STUB_LOG"
[[ "${1:-}" == "run" ]] || exit 0
host=""
while (( $# > 0 )); do
  if [[ "$1" == "-v" ]]; then host="${2%:/zap/wrk:rw}"; shift; fi
  shift
done
stat -c %a -- "$host/.." "$host" > "$STUB_DIR/zap.modes"
printf '%s\n' '{"site": []}' > "$host/zap.json"
EOF
  chmod +x -- "$T/bin/docker"
  run bash "$RUN_SCANS" --mode staging --target "$T/proj"
  expect_rc 0
  grep -qxE '^docker run --rm -v [^ ]+[/\\]raw[/\\]zap:/zap/wrk:rw ghcr\.io/zaproxy/zaproxy@sha256:[0-9a-f]{64} zap-baseline\.py -t https://staging\.example\.com -J zap\.json -I$' "$T/calls.log" \
    || fail "docker call: $(< "$T/calls.log")"
  ! grep -qF -- .security-reports "$T/calls.log" || fail "raw output under the report tree: $(< "$T/calls.log")"
  expect_json "$(report_dir)/summary.json" scanners.zap.status passed
  [[ -f "$(report_dir)/zap.json" ]] || fail "zap.json not saved"
  # Git Bash fakes file modes, so check them only where the filesystem keeps them.
  mkdir -- "$T/probe"
  chmod 0777 -- "$T/probe"
  if [[ "$(stat -c %a -- "$T/probe")" == 777 ]]; then
    [[ "$(tr '\n' ' ' < "$T/bin/zap.modes")" == "700 777 " ]] || fail "raw and zap modes: $(< "$T/bin/zap.modes")"
  fi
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

# trivy copies the source lines of a misconfiguration or secret into its
# report, and masks only secrets its own rules match.
trivy_report_redacted() {
  local secret="FAKE-TRIVY-SECRET-4c2e"
  printf '%s\n' '{"Results": [{"Misconfigurations": [{"Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"Provider": "AWS", "Code": {"Lines": [{"Content": "password = \"'"$secret"'\""}]}}}], "Secrets": [{"Severity": "CRITICAL", "Match": "'"$secret"'", "Code": {"Lines": [{"Content": "'"$secret"'"}]}}]}]}' > "$T/raw.json"
  run "$PY" -I "$REPO/scripts/lib/summarize.py" import trivy "$T/raw.json" "$T/trivy.json"
  expect_rc 0
  [[ "$(< "$T/out")" == "1 1 0 0" ]] || fail "counts: $(< "$T/out")"
  expect_json "$T/trivy.json" Results.0.Misconfigurations.0.CauseMetadata.Provider AWS
  ! grep -qF -- "$secret" "$T/trivy.json" || fail "secret value found in trivy.json"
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
  # shellcheck disable=SC2016  # $KEY is a literal semgrep metavariable name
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

# --- install-scanners.sh: Windows, release, and apt-pipx methods ------------

readonly NOT_NATIVE="not native on Windows: run it in WSL or in GitHub Actions CI"

# make_fixtures.py PINS WWW MODE TOOL: for every row of the pins file PINS,
# write a fixture archive named after its asset into WWW, holding a fake
# binary that prints "<tool> version 9.9.9" under the row's member name. Then
# rewrite PINS with the fixtures' real hashes. For TOOL, MODE "evil" puts
# ../MEMBER and bin/MEMBER in the archive but no MEMBER, and MODE "badsha"
# pins a hash that does not match.
cat > "$SUITE_TMP/make_fixtures.py" <<'EOF'
import hashlib, io, os, sys, tarfile, zipfile
pins, www, mode, target = sys.argv[1:5]

def fake(tool):
    return ("#!/usr/bin/env bash\nprintf '%%s\\n' '%s version 9.9.9'\n" % tool).encode()

def build(path, members):
    if path.endswith(".tar.gz"):
        with tarfile.open(path, "w:gz") as archive:
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o755
                archive.addfile(info, io.BytesIO(data))
    else:
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in members:
                info = zipfile.ZipInfo(name)
                info.external_attr = 0o100755 << 16
                archive.writestr(info, data)

rows = []
with open(pins, encoding="utf-8") as handle:
    for line in handle:
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        tool, os_, arch, version, asset, _, member = fields
        members = [(member, fake(tool))]
        if mode == "evil" and tool == target:
            members = [("../" + member, fake(tool)), ("bin/" + member, fake(tool))]
        path = os.path.join(www, asset)
        build(path, members)
        with open(path, "rb") as archive:
            digest = hashlib.sha256(archive.read()).hexdigest()
        if mode == "badsha" and tool == target:
            digest = hashlib.sha256(b"not the fixture").hexdigest()
        rows.append(" ".join([tool, os_, arch, version, asset, digest, member]))
with open(pins, "w", newline="\n") as handle:
    handle.write("\n".join(rows) + "\n")
EOF

# release_setup [MODE [TOOL]]: copy scripts/ to $T/scripts and pin fixture
# archives, served by the curl stub, in the copy's scanner-pins.txt.
release_setup() {
  mkdir -- "$T/proj"
  cp -R -- "$REPO/scripts" "$T/scripts"
  "$PY" -I "$SUITE_TMP/make_fixtures.py" "$T/scripts/lib/scanner-pins.txt" "$T/bin/www" \
    "${1:-good}" "${2:-}"
}

# pinned TOOL OS ARCH COLUMN: print one column (4 version, 5 asset, 6 sha256,
# 7 member) of the test copy's pins row.
pinned() {
  awk -v t="$1" -v o="$2" -v a="$3" -v c="$4" '$1 == t && $2 == o && $3 == a { print $c }' \
    "$T/scripts/lib/scanner-pins.txt"
}

# release_url REPO TOOL OS ARCH: the download URL for that pins row.
release_url() {
  printf 'https://github.com/%s/releases/download/v%s/%s' \
    "$1" "$(pinned "$2" "$3" "$4" 4)" "$(pinned "$2" "$3" "$4" 5)"
}

expect_installed() {
  [[ -f "$T/home/.local/bin/$1" && -x "$T/home/.local/bin/$1" ]] || fail "$1 is not installed"
  grep -qE "^$1 +installed +$1 version 9\.9\.9 " "$T/out" || fail "table row for $1: $(< "$T/out")"
}

expect_note_once() {
  [[ "$(grep -cxF "semgrep: $NOT_NATIVE" "$T/err")" == 1 ]] || fail "semgrep note: $(< "$T/err")"
}

# On Git Bash, winget installs gitleaks and trivy at the pinned version, and
# nuclei, which has no winget package, comes from its pinned release.
install_windows() {
  release_setup
  set_platform MINGW64_NT-10.0-26100 x86_64
  stub winget
  stub docker
  run bash "$T/scripts/install-scanners.sh" --yes --target "$T/proj"
  grep -qx "winget install --id Gitleaks.Gitleaks --exact --source winget --version $(pinned gitleaks windows amd64 4)" "$T/calls.log" \
    || fail "gitleaks winget call: $(< "$T/calls.log")"
  grep -qx "winget install --id AquaSecurity.Trivy --exact --source winget --version $(pinned trivy windows amd64 4)" "$T/calls.log" \
    || fail "trivy winget call: $(< "$T/calls.log")"
  grep -qE -- "^curl -fsSL --proto =https --proto-redir =https --tlsv1\.2 -o [^ ]+ $(release_url projectdiscovery/nuclei nuclei windows amd64)$" "$T/calls.log" \
    || fail "nuclei download: $(< "$T/calls.log")"
  [[ "$(grep -c '^curl ' "$T/calls.log")" == 1 ]] || fail "curl calls: $(< "$T/calls.log")"
  [[ -f "$T/home/.local/bin/nuclei.exe" ]] || fail "nuclei.exe not installed: $(< "$T/err")"
  ! grep -qE '^(apt-get|sudo|pipx|scoop|brew|go) ' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
  expect_note_once
  grep -qE "^semgrep +n/a .*; $NOT_NATIVE$" "$T/out" || fail "semgrep row: $(< "$T/out")"
}

# With every other required tool present, a missing semgrep on Windows
# leaves the exit code at 0.
install_windows_semgrep_not_counted() {
  mkdir -- "$T/proj"
  set_platform MINGW64_NT-10.0-26100 x86_64
  stub gitleaks
  stub trivy
  stub nuclei
  stub docker
  run bash "$INSTALL" --yes --target "$T/proj"
  expect_rc 0
  expect_note_once
  grep -qE "^semgrep +n/a .*; $NOT_NATIVE$" "$T/out" || fail "semgrep row: $(< "$T/out")"
  ! grep -qE '^(winget|scoop|pipx|apt-get|sudo|curl) ' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
}

# A semgrep that works on Windows (installed some other way) is just installed.
install_windows_semgrep_present() {
  mkdir -- "$T/proj"
  set_platform MINGW64_NT-10.0-26100 x86_64
  stub semgrep
  run bash "$INSTALL" --check --target "$T/proj"
  expect_rc 0
  grep -qE '^semgrep +installed .*\(required\)$' "$T/out" || fail "semgrep row: $(< "$T/out")"
}

install_windows_check() {
  mkdir -- "$T/proj"
  set_platform MINGW64_NT-10.0-26100 x86_64
  printf 'keep\n' > "$T/home/.profile"
  stub winget
  stub scoop
  local before
  before="$(ls -lAR "$T/home")"
  run bash "$INSTALL" --check --target "$T/proj"
  expect_rc 0
  grep -qE '^TOOL +STATUS +VERSION +NEEDED_FOR$' "$T/out" || fail "no table header: $(< "$T/out")"
  grep -qE "^semgrep +n/a .*; $NOT_NATIVE$" "$T/out" || fail "semgrep row: $(< "$T/out")"
  grep -qE '^gitleaks +missing ' "$T/out" || fail "gitleaks row: $(< "$T/out")"
  expect_no_calls
  [[ "$(ls -lAR "$T/home")" == "$before" ]] || fail "HOME changed"
  [[ ! -e "$T/home/.local" ]] || fail "created $T/home/.local"
}

# install_linux_release MACHINE ARCH: on bare Linux, all three release tools
# come from their pinned releases for that CPU.
install_linux_release() {
  release_setup
  set_platform Linux "$1"
  stub semgrep
  stub docker
  run bash "$T/scripts/install-scanners.sh" --yes --target "$T/proj"
  expect_rc 0
  local row tool repo
  for row in "gitleaks|gitleaks/gitleaks" "trivy|aquasecurity/trivy" "nuclei|projectdiscovery/nuclei"; do
    IFS='|' read -r tool repo <<< "$row"
    expect_installed "$tool"
    grep -qE -- "^curl -fsSL --proto =https --proto-redir =https --tlsv1\.2 -o [^ ]+ $(release_url "$repo" "$tool" linux "$2")$" "$T/calls.log" \
      || fail "$tool download: $(< "$T/calls.log")"
  done
  [[ "$("$T/home/.local/bin/gitleaks" --version)" == "gitleaks version 9.9.9" ]] || fail "gitleaks --version"
  [[ "$(grep -cxF "note: add $T/home/.local/bin to PATH" "$T/err")" == 1 ]] || fail "PATH note: $(< "$T/err")"
}

# A pinned hash that does not match stops the run: trivy is not installed,
# and nuclei, the next release tool, is never downloaded.
install_release_mismatch() {
  release_setup badsha trivy
  set_platform Linux x86_64
  stub semgrep
  stub docker
  mkdir -- "$T/tmp"
  run env TMPDIR="$T/tmp" bash "$T/scripts/install-scanners.sh" --yes --target "$T/proj"
  expect_rc 1
  local asset want got
  asset="$(pinned trivy linux amd64 5)"
  want="$(pinned trivy linux amd64 6)"
  got="$("$PY" -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$T/bin/www/$asset")"
  grep -qxF "error: SHA-256 mismatch for $asset: expected $want, got $got; nothing installed" "$T/err" \
    || fail "no mismatch error: $(< "$T/err")"
  [[ "$(ls -A "$T/home/.local/bin")" == "gitleaks" ]] || fail "bin dir: $(ls -A "$T/home/.local/bin")"
  [[ "$(grep -c '^curl ' "$T/calls.log")" == 2 ]] || fail "curl calls: $(< "$T/calls.log")"
  ! grep -q 'nuclei' "$T/calls.log" || fail "nuclei attempted after a mismatch: $(< "$T/calls.log")"
  ! grep -qE '^TOOL ' "$T/out" || fail "run went on to the table"
  [[ -z "$(ls -A "$T/tmp")" ]] || fail "temp files left: $(ls -A "$T/tmp")"
}

# install_pinned SEMGREP WANT_RC: with --pinned on Linux, where brew, pipx,
# and go are on PATH, the three release tools still come from their pinned
# releases. semgrep has no pinned source, so it is left alone: a missing one
# exits 1, a usable one (SEMGREP=yes) exits 0.
install_pinned() {
  release_setup
  stub_managers
  stub docker
  if [[ "$1" == "yes" ]]; then stub semgrep; fi
  run bash "$T/scripts/install-scanners.sh" --pinned --yes --target "$T/proj"
  expect_rc "$2"
  local row tool repo
  for row in "gitleaks|gitleaks/gitleaks" "trivy|aquasecurity/trivy" "nuclei|projectdiscovery/nuclei"; do
    IFS='|' read -r tool repo <<< "$row"
    expect_installed "$tool"
    grep -qF -- "$(release_url "$repo" "$tool" linux amd64)" "$T/calls.log" \
      || fail "$tool download: $(< "$T/calls.log")"
  done
  ! grep -qE '^(brew|pipx|go|npm|scoop|apt-get|sudo) ' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
  if [[ "$1" == "yes" ]]; then
    ! grep -q '^semgrep: ' "$T/err" || fail "semgrep note: $(< "$T/err")"
  else
    grep -qxE '^semgrep: no pinned install method found on (linux|wsl); see https://semgrep\.dev/docs/getting-started/quickstart$' "$T/err" \
      || fail "no semgrep note: $(< "$T/err")"
  fi
}

# install_bad_pins CONTENT: a malformed pins file exits 2 before any download.
install_bad_pins() {
  release_setup
  set_platform Linux x86_64
  printf '%b' "$1" > "$T/scripts/lib/scanner-pins.txt"
  run bash "$T/scripts/install-scanners.sh" --yes --target "$T/proj"
  expect_rc 2
  grep -qE '^error: .*scanner-pins\.txt line [0-9]+: ' "$T/err" || fail "no pins error: $(< "$T/err")"
  expect_no_calls
  [[ ! -e "$T/home/.local" ]] || fail "created $T/home/.local"
}

install_release_member_missing() {
  release_setup evil gitleaks
  set_platform Linux x86_64
  stub semgrep
  stub docker
  mkdir -- "$T/tmp"
  run env TMPDIR="$T/tmp" bash "$T/scripts/install-scanners.sh" --yes --target "$T/proj"
  expect_rc 1
  grep -qx 'warning: install of gitleaks failed: archive has 0 entries named gitleaks, want 1' "$T/err" \
    || fail "no member warning: $(< "$T/err")"
  [[ -z "$(find "$T" -name gitleaks -print)" ]] || fail "wrote $(find "$T" -name gitleaks -print)"
  [[ -z "$(ls -A "$T/tmp")" ]] || fail "temp files left: $(ls -A "$T/tmp")"
  expect_installed trivy
  expect_installed nuclei
  [[ "$(ls -A "$T/home/.local/bin")" == $'nuclei\ntrivy' ]] || fail "bin dir: $(ls -A "$T/home/.local/bin")"
}

install_release_no_tty() {
  release_setup
  set_platform Linux x86_64
  RC=0
  bash "$T/scripts/install-scanners.sh" --target "$T/proj" < /dev/null > "$T/out" 2> "$T/err" || RC=$?
  expect_rc 1
  ! grep -q '^curl' "$T/calls.log" || fail "network before consent: $(< "$T/calls.log")"
  [[ ! -e "$T/home/.local" ]] || fail "created $T/home/.local without consent"
}

# trivy has no Windows arm64 pin, so with no package manager there is no
# method for it; gitleaks does have one.
install_no_pin_for_arch() {
  release_setup
  set_platform MINGW64_NT-10.0-26100 aarch64
  run bash "$T/scripts/install-scanners.sh" --yes --target "$T/proj"
  grep -qxF 'trivy: no supported install method found on windows-gitbash; see https://trivy.dev/latest/getting-started/installation/' "$T/err" \
    || fail "no trivy docs line: $(< "$T/err")"
  ! grep -q 'trivy' "$T/calls.log" || fail "trivy download: $(< "$T/calls.log")"
  grep -qF -- "$(release_url gitleaks/gitleaks gitleaks windows arm64)" "$T/calls.log" \
    || fail "gitleaks arm64 download: $(< "$T/calls.log")"
  [[ -f "$T/home/.local/bin/gitleaks.exe" ]] || fail "gitleaks.exe not installed"
}

# install_apt_pipx UID: semgrep with no pipx but apt-get. The apt-get stub
# drops a pipx stub into $T/bin, as apt would.
install_apt_pipx() {
  mkdir -- "$T/proj"
  cp -- "$SUITE_TMP/stub" "$T/bin/sudo"
  cat > "$T/bin/apt-get" <<EOF
#!/usr/bin/env bash
printf 'apt-get %s\n' "\$*" >> "\$STUB_LOG"
cp -- "$SUITE_TMP/stub" "\$STUB_DIR/pipx"
EOF
  cat > "$T/bin/id" <<EOF
#!/usr/bin/env bash
printf '%s\n' '$1'
EOF
  chmod +x -- "$T/bin/apt-get" "$T/bin/id"
  run bash "$INSTALL" --yes --target "$T/proj"
  if [[ "$1" == 0 ]]; then
    grep -qx 'apt-get install -y pipx' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
    ! grep -q '^sudo' "$T/calls.log" || fail "sudo as root: $(< "$T/calls.log")"
    grep -qx 'pipx install semgrep' "$T/calls.log" || fail "no pipx install: $(< "$T/calls.log")"
  else
    grep -qx 'sudo apt-get install -y pipx' "$T/calls.log" || fail "calls: $(< "$T/calls.log")"
  fi
}

# run_scans_semgrep_reason KERNEL REASON: diff mode with no semgrep.
run_scans_semgrep_reason() {
  make_repo
  set_platform "$1" x86_64
  run bash "$RUN_SCANS" --mode diff --target "$T/proj"
  expect_rc 0
  expect_json "$(report_dir)/summary.json" scanners.semgrep.status skipped
  expect_json "$(report_dir)/summary.json" scanners.semgrep.reason "$2"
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
run_test "staging runs zap from a digest-pinned image with its own writable mount outside the report tree" staging_zap_pinned_image_and_mount
run_test "staging drops HTTP request and response bodies from nuclei.jsonl" staging_nuclei_report_redacted
run_test "zap reports drop alert evidence and otherinfo" zap_report_redacted
run_test "trivy reports drop copied source lines and secret matches" trivy_report_redacted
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
run_test "install --yes on Git Bash uses pinned winget and the pinned nuclei release" install_windows
run_test "install on Git Bash does not count a missing semgrep as missing" install_windows_semgrep_not_counted
run_test "install --check on Git Bash shows a working semgrep as installed" install_windows_semgrep_present
run_test "install --check on Git Bash marks semgrep n/a and changes nothing" install_windows_check
run_test "install --yes on bare Linux x86_64 installs the pinned releases" install_linux_release x86_64 amd64
run_test "install --yes on bare Linux aarch64 installs the arm64 releases" install_linux_release aarch64 arm64
run_test "install --pinned uses only pinned releases and exits 1 without semgrep" install_pinned no 1
run_test "install --pinned exits 0 when semgrep is already usable" install_pinned yes 0
run_test "install stops at a SHA-256 mismatch and installs nothing more" install_release_mismatch
run_test "install rejects a pins row with a short sha256" install_bad_pins \
  "gitleaks linux amd64 8.30.1 gitleaks_8.30.1_linux_x64.tar.gz $(printf '%063d' 0) gitleaks\n"
run_test "install rejects a pins row whose member has a path" install_bad_pins \
  "gitleaks linux amd64 8.30.1 gitleaks_8.30.1_linux_x64.tar.gz $(printf '%064d' 0) ../x\n"
run_test "install rejects a duplicate pins row" install_bad_pins \
  "# ok\ntrivy linux amd64 0.77.0 trivy_0.77.0_Linux-64bit.tar.gz $(printf '%064d' 0) trivy\ntrivy linux amd64 0.77.0 trivy_0.77.0_Linux-64bit.tar.gz $(printf '%064d' 0) trivy\n"
run_test "install rejects an archive without the exact binary member" install_release_member_missing
run_test "install without a terminal or --yes makes no network call" install_release_no_tty
run_test "install offers no release where no pin exists for the arch" install_no_pin_for_arch
run_test "install uses sudo apt-get to get pipx when not root" install_apt_pipx 1000
run_test "install uses apt-get without sudo as root, then pipx" install_apt_pipx 0
run_test "run-scans skips semgrep on Git Bash with the Windows reason" run_scans_semgrep_reason \
  MINGW64_NT-10.0-26100 "semgrep does not run natively on Windows; run it in WSL or CI"
run_test "run-scans skips a missing semgrep on Linux as not installed" run_scans_semgrep_reason \
  Linux "not installed"

run_test "bash -n passes on every .sh file" all_scripts_parse
run_test "no eval, backticks, or CRLF in .sh files" no_eval_backticks_or_crlf

printf '\n%d passed, %d failed\n' "$passed" "$failed"
(( failed == 0 ))
