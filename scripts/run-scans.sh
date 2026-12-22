#!/usr/bin/env bash
# Run the free scanners and write JSON reports to .security-reports/<UTC time>/.
#   diff     gitleaks, semgrep, trivy on files changed since --base (plus untracked)
#   full     gitleaks, semgrep, trivy on the whole target
#   staging  nuclei and OWASP ZAP baseline against project.staging_url only
# Exit: 0 clean, 1 findings at or above --fail-on or a scanner error,
#       2 usage, config, or staging-guard abort.
set -euo pipefail
umask 077
export LC_ALL=C

lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib"
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$lib_dir/common.sh"

# id|binary|modes|exit codes that still mean "ran"|report file
readonly SCANNERS=(
  "gitleaks|gitleaks|diff full|0|gitleaks.json"
  "semgrep|semgrep|diff full|0|semgrep.json"
  "trivy|trivy|diff full|0|trivy.json"
  "nuclei|nuclei|staging|0|nuclei.jsonl"
  "zap|docker|staging|0 1 2|zap.json"
)

# stable as of 2026-12-21; bump in a reviewed PR with
# `docker buildx imagetools inspect ghcr.io/zaproxy/zaproxy:stable`
readonly ZAP_IMAGE="ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

# detected_stacks id -> semgrep rulesets
readonly STACK_RULESETS=(
  "js_ts:p/javascript p/typescript"
  "python:p/python"
  "go:p/golang"
  "dotnet:p/csharp"
  "ruby:p/ruby"
  "docker:p/dockerfile"
  "terraform:p/terraform"
)

mode=""
target="$PWD"
config=""
base="HEAD"
fail_on="HIGH"
rate_limit=50

work=""
raw_dir=""
scan_root=""
out=""
copied=0
summary_done=0
staging_url=""
prod_entries=()
rulesets=()
cmd=()
results=()

# A run that stops before summary.json exists leaves no report dir behind:
# a report is written whole or not at all.
# shellcheck disable=SC2317,SC2329  # run by the EXIT trap
cleanup() {
  if [[ -n "$raw_dir" ]]; then rm -rf -- "$raw_dir"; fi
  if [[ -n "$out" ]] && (( summary_done == 0 )); then rm -rf -- "$out"; fi
  if [[ -n "$work" ]]; then rm -rf -- "$work"; fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/run-scans.sh --mode diff|full|staging [options]

  --mode MODE       diff: changed and untracked files; full: whole target;
                    staging: nuclei and ZAP baseline against staging_url only.
  --target DIR      Project to scan (default: current directory).
  --config FILE     Config file (default: DIR/security-config.yaml).
  --base REF        diff mode: compare the working tree with REF (default: HEAD).
  --fail-on LEVEL   CRITICAL, HIGH, MEDIUM, or LOW (default: HIGH).
  --rate-limit N    staging mode: nuclei requests per second, 1-1000 (default: 50).
  -h, --help        Show this help.

Exit codes: 0 clean, 1 findings at or above --fail-on or a scanner error,
2 usage, config, or staging-guard abort.
EOF
}

usage_error() { printf 'error: %s\n' "$1" >&2; usage >&2; exit 2; }

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --mode|--target|--config|--base|--fail-on|--rate-limit)
        (( $# >= 2 )) || usage_error "$1 needs a value"
        case "$1" in
          --mode) mode="$2" ;;
          --target) target="$2" ;;
          --config) config="$2" ;;
          --base) base="$2" ;;
          --fail-on) fail_on="$2" ;;
          --rate-limit) rate_limit="$2" ;;
        esac
        shift
        ;;
      -h|--help) usage; exit 0 ;;
      *) usage_error "unknown argument: $1" ;;
    esac
    shift
  done
  [[ "$mode" =~ ^(diff|full|staging)$ ]] || usage_error "--mode must be diff, full, or staging"
  [[ "$fail_on" =~ ^(CRITICAL|HIGH|MEDIUM|LOW)$ ]] || usage_error "--fail-on must be CRITICAL, HIGH, MEDIUM, or LOW"
  if [[ ! "$rate_limit" =~ ^[1-9][0-9]{0,3}$ ]] || (( rate_limit > 1000 )); then
    usage_error "--rate-limit must be a whole number from 1 to 1000"
  fi
  [[ "$base" =~ ^[A-Za-z0-9._/~^@{}][A-Za-z0-9._/~^@{}-]*$ ]] || usage_error "--base is not a valid git ref"
  [[ -d "$target" ]] || die "--target is not a directory: $target" 2
  target="$(cd -- "$target" && pwd -P)"
  config="${config:-$target/security-config.yaml}"
  [[ -f "$config" ]] || die "config not found: $config (run scripts/setup.sh)" 2
}

# Staging guard. Reads the config, validates every production entry, and
# checks the staging URL. Any problem aborts with exit 2.
load_staging_target() {
  local entry
  config_list "$config" project production_domains
  prod_entries=()
  for entry in ${cfg_items[@]+"${cfg_items[@]}"}; do
    entry="$(normalize_host "$entry")"
    valid_prod_entry "$entry" || die "staging guard: $lib_reason" 2
    prod_entries+=("$entry")
  done
  config_scalar "$config" project staging_url
  recheck_staging "$cfg_value"
  staging_url="$parsed_url"
}

# Run before every active scanner, on the validated copy of the URL.
recheck_staging() {
  staging_guard "$1" ${prod_entries[@]+"${prod_entries[@]}"} || die "staging guard: $lib_reason" 2
}

load_rulesets() {
  local stack row found ruleset
  config_list "$config" project detected_stacks
  rulesets=(--config p/owasp-top-ten --config p/security-audit)
  for stack in ${cfg_items[@]+"${cfg_items[@]}"}; do
    found=0
    for row in "${STACK_RULESETS[@]}"; do
      [[ "${row%%:*}" == "$stack" ]] || continue
      found=1
      for ruleset in ${row#*:}; do rulesets+=(--config "$ruleset"); done
    done
    (( found == 1 )) || die "unknown stack in project.detected_stacks: $stack" 2
  done
}

make_report_dir() {
  local stamp="$1" root="$target/.security-reports" n=1 dir
  [[ ! -L "$root" ]] || die "$root is a symlink" 2
  mkdir -p -- "$root"
  dir="$root/$stamp"
  until mkdir -- "$dir" 2> /dev/null; do
    n=$((n + 1))
    (( n <= 100 )) || die "cannot create a report directory under $root" 1
    dir="$root/$stamp-$n"
  done
  out="$dir"
  # Unredacted scanner output stays outside the report tree, so a run killed
  # before cleanup cannot leave it where reports are read or uploaded.
  raw_dir="$work/raw"
  mkdir -- "$raw_dir"
}

# Copy changed and untracked files (NUL-safe) into a temp tree and point
# scan_root at it. Sets copied to the number of files copied.
build_diff_tree() {
  local list="$work/changed" path
  git -C "$target" rev-parse --is-inside-work-tree > /dev/null 2>&1 \
    || die "--mode diff needs a git work tree: $target" 2
  git -C "$target" rev-parse --verify --quiet "$base^{commit}" > /dev/null \
    || die "--base is not a commit: $base" 2
  git -c core.fsmonitor=false -C "$target" diff --name-only --relative -z --diff-filter=ACMR "$base" -- > "$list"
  git -c core.fsmonitor=false -C "$target" ls-files --others --exclude-standard -z >> "$list"
  mkdir -- "$work/tree"
  while IFS= read -r -d '' path; do
    case "$path" in
      /*|..|../*|*/../*|*/..) continue ;;
      .security-reports/*) continue ;;
    esac
    [[ -f "$target/$path" && ! -L "$target/$path" ]] || continue
    mkdir -p -- "$work/tree/$(dirname -- "$path")"
    cp -p -- "$target/$path" "$work/tree/$path"
    copied=$((copied + 1))
  done < "$list"
  scan_root="$work/tree"
}

# build_cmd ID RAW_REPORT: fill cmd with the scanner's argv. Scanners run with
# scan_root as their working directory and scan ".", so report paths are
# relative to the project, not to the temp tree that diff mode deletes.
build_cmd() {
  case "$1" in
    gitleaks)
      cmd=(gitleaks dir . --redact --no-banner --exit-code 0
        --report-format json --report-path "$2") ;;
    semgrep)
      cmd=(semgrep scan --metrics=off --json --output "$2" "${rulesets[@]}" .) ;;
    trivy)
      # shellcheck disable=SC2054  # one comma-separated argument
      cmd=(trivy fs --quiet --format json --output "$2"
        --scanners vuln,secret,misconfig --exit-code 0 .) ;;
    nuclei)
      # -omit-raw keeps HTTP request and response bodies (an exposed .env,
      # say) out of the report. -disable-redirects keeps a staging redirect
      # from carrying payloads to a host the staging guard never checked.
      # shellcheck disable=SC2054  # one comma-separated argument
      cmd=(nuclei -u "$staging_url" -jsonl -o "$2" -silent
        -etags dos,fuzz -es info -rate-limit "$rate_limit" -disable-update-check
        -omit-raw -omit-template -disable-redirects) ;;
    zap)
      # Writes its report into the mounted dir that holds RAW_REPORT. A
      # localhost target needs host networking (--network host on Linux,
      # host.docker.internal elsewhere).
      local mount="${2%/*}"
      local prefix=()
      # Git Bash would rewrite HOST:/zap/wrk:rw into a ;-joined Windows path
      # list, and Docker Desktop needs a Windows host path.
      if [[ "$platform" == "windows-gitbash" ]]; then
        mount="$(cygpath -w -- "$mount")"
        prefix=(env MSYS_NO_PATHCONV=1)
      fi
      cmd=("${prefix[@]}" docker run --rm -v "$mount:/zap/wrk:rw" "$ZAP_IMAGE"
        zap-baseline.py -t "$staging_url" -J "${2##*/}" -I) ;;
    *) die "no command for scanner $1" ;;
  esac
}

# record ID STATUS REASON REPORT C H M L
record() { results+=("$@"); }

skip_all() {
  local row id modes
  for row in "${SCANNERS[@]}"; do
    IFS='|' read -r id _ modes _ _ <<< "$row"
    [[ " $modes " == *" $mode "* ]] || continue
    record "$id" skipped "$1" "" 0 0 0 0
  done
}

# run_scanner ROW: run one scanner and record its result.
run_scanner() {
  local id bin modes ok_exits file raw rc=0 counts status reason
  IFS='|' read -r id bin modes ok_exits file <<< "$1"
  if ! command -v "$bin" > /dev/null 2>&1; then
    reason="not installed"
    if [[ "$id" == "semgrep" && "$platform" == "windows-gitbash" ]]; then
      reason="semgrep does not run natively on Windows; run it in WSL or CI"
    fi
    record "$id" skipped "$reason" "" 0 0 0 0
    return 0
  fi
  if [[ "$id" == "zap" ]] && ! docker info > /dev/null 2>&1; then
    record "$id" skipped "docker is installed but not running or not reachable" "" 0 0 0 0
    return 0
  fi
  raw="$raw_dir/$file"
  # ZAP's container runs as uid 1000, which need not own raw_dir (a GitHub
  # runner is uid 1001). It writes to its own empty world-writable dir, which
  # other host users cannot reach because raw_dir stays mode 700. A separate
  # chmod, since Git Bash's noacl mounts make mkdir -m fail.
  if [[ "$id" == "zap" ]]; then
    mkdir -- "$raw_dir/zap"
    chmod 0777 -- "$raw_dir/zap"
    raw="$raw_dir/zap/$file"
  fi
  build_cmd "$id" "$raw"
  # nuclei writes no file when it finds nothing.
  if [[ "$id" == "nuclei" ]]; then : > "$raw"; fi
  if [[ "$mode" == "staging" ]]; then recheck_staging "$staging_url"; fi
  printf 'running %s\n' "$id"
  (cd -- "$scan_root" && "${cmd[@]}") > /dev/null 2> "$out/$id.stderr.log" || rc=$?
  if [[ " $ok_exits " != *" $rc "* ]]; then
    if [[ "$id" == "nuclei" ]] && grep -q 'no templates' "$out/$id.stderr.log"; then
      record "$id" error "no nuclei templates; run scripts/install-scanners.sh" "" 0 0 0 0
      return 0
    fi
    record "$id" error "exit code $rc (see $id.stderr.log)" "" 0 0 0 0
    return 0
  fi
  if ! counts="$("$PYTHON" -I "$lib_dir/summarize.py" import "$id" "$raw" "$out/$file" 2>> "$out/$id.stderr.log")"; then
    record "$id" error "report missing or unparseable (see $id.stderr.log)" "" 0 0 0 0
    return 0
  fi
  [[ "$counts" =~ ^[0-9]+\ [0-9]+\ [0-9]+\ [0-9]+$ ]] || die "bad counts from summarize.py: $counts"
  [[ -s "$out/$id.stderr.log" ]] || rm -f -- "$out/$id.stderr.log"
  status=passed
  [[ "$counts" == "0 0 0 0" ]] || status=findings
  # Word splitting of counts is intended: four numbers.
  # shellcheck disable=SC2086
  record "$id" "$status" "" "$file" $counts
}

print_results() {
  local i
  printf '%-10s %-9s %-8s %-6s %-6s %-6s %s\n' SCANNER STATUS CRITICAL HIGH MEDIUM LOW REASON
  for (( i = 0; i < ${#results[@]}; i += 8 )); do
    printf '%-10s %-9s %-8s %-6s %-6s %-6s %s\n' "${results[i]}" "${results[i+1]}" \
      "${results[i+4]}" "${results[i+5]}" "${results[i+6]}" "${results[i+7]}" "${results[i+2]}"
  done
}

main() {
  local started_at stamp row modes rc
  parse_args "$@"
  # Staging guard runs before any directory is created or any tool is run.
  if [[ "$mode" == "staging" ]]; then load_staging_target; else load_rulesets; fi
  find_python
  # Only a skip reason depends on the platform, so an unknown one is not an error.
  detect_platform || true
  started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  work="$(mktemp -d)"
  scan_root="$target"
  if [[ "$mode" == "diff" ]]; then build_diff_tree; fi
  stamp="${started_at//[-:]/}"
  make_report_dir "$stamp"
  if [[ "$mode" == "diff" ]] && (( copied == 0 )); then
    skip_all "no changed files"
  else
    for row in "${SCANNERS[@]}"; do
      IFS='|' read -r _ _ modes _ _ <<< "$row"
      [[ " $modes " == *" $mode "* ]] || continue
      run_scanner "$row"
    done
  fi
  rc="$("$PYTHON" -I "$lib_dir/summarize.py" summary "$out/summary.json" \
    "$mode" "$started_at" "$fail_on" ${results[@]+"${results[@]}"})"
  [[ "$rc" =~ ^[01]$ ]] || die "summarize.py returned no exit code"
  summary_done=1
  print_results
  printf 'summary: %s\n' "$out/summary.json"
  exit "$rc"
}

main "$@"
