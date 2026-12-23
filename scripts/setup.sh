#!/usr/bin/env bash
# Generate security-config.yaml for a project.
# Detects the tech stack, asks a few questions, validates every answer,
# and writes the config atomically. Fails closed on any invalid input.
set -euo pipefail
IFS=$'\n\t'
umask 022
export LC_ALL=C

# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib/common.sh"

readonly CONFIG_NAME="security-config.yaml"
readonly AUTH_TYPES=(none session_cookie jwt oauth_oidc api_key mixed)

# stack_id:file glob. Rows for one stack stay together; output follows table order.
readonly STACK_TABLE=(
  "js_ts:package.json" "js_ts:tsconfig.json"
  "python:pyproject.toml" "python:requirements*.txt" "python:setup.py" "python:Pipfile"
  "go:go.mod"
  "dotnet:*.csproj" "dotnet:*.fsproj" "dotnet:*.sln"
  "ruby:Gemfile"
  "docker:Dockerfile" "docker:Dockerfile.*" "docker:docker-compose*.yml"
  "docker:docker-compose*.yaml" "docker:compose.yml" "docker:compose.yaml"
  "terraform:*.tf"
)
readonly PRUNE_DIRS=(.git node_modules vendor .venv venv dist build .terraform)

# module_id:what it turns on
readonly MODULE_TABLE=(
  "multi_tenant_saas:tenant isolation and IDOR checks"
  "api_keys:API key storage, scope, and rotation checks"
  "ai_llm:prompt injection, output handling, and guardrail checks"
  "realtime_voice:ephemeral session and audio retention checks"
  "embeddable_widget:frame-ancestors, origin, and postMessage checks"
  "server_side_url_fetcher:SSRF checks"
  "database:database access rules, permissions, migrations, and backup checks"
  "firebase_gcp:Firebase, Cloud Run, container, and Google Cloud IAM checks"
)
# module_id:file glob. A match turns the module on by default.
readonly MODULE_FILES=(
  "database:firestore.rules" "database:database.rules.json" "database:schema.prisma"
  "database:*.sql"
  "firebase_gcp:firebase.json" "firebase_gcp:.firebaserc" "firebase_gcp:cloudbuild.yaml"
  "firebase_gcp:cloudbuild.yml"
)
readonly SECURITY_HEADERS=(
  Content-Security-Policy Strict-Transport-Security X-Content-Type-Options
  X-Frame-Options Referrer-Policy Permissions-Policy
)
readonly FORBIDDEN_DATA=(passwords api_keys session_tokens audio transcripts pii)

readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$'

force=0
interactive=1
target="$PWD"
tmp_file=""

# Values filled by the parse_* functions. Arrays may be empty, so they are
# expanded as ${arr[@]+"${arr[@]}"} to stay safe under set -u on bash 3.2.
stacks=()
project_name=""
prod_domains=()
staging_url=""
auth_type=""
yes_no=""
module_values=()

warn() { printf 'invalid: %s\n' "$1" >&2; }

join_list() {
  local out="" item
  for item in "$@"; do out+="${out:+, }$item"; done
  printf '%s' "$out"
}

stack_summary() {
  local summary
  summary="$(join_list ${stacks[@]+"${stacks[@]}"})"
  printf '%s' "${summary:-none}"
}

cleanup() {
  if [[ -n "$tmp_file" ]]; then rm -f -- "$tmp_file"; fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/setup.sh [--force] [--non-interactive] [--target DIR]

Detect the project's tech stack and write DIR/security-config.yaml.

  --force            Overwrite an existing security-config.yaml.
  --non-interactive  Take every default and ask nothing.
  --target DIR       Project to scan and write into (default: current directory).
  -h, --help         Show this help.
EOF
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --force) force=1 ;;
      --non-interactive) interactive=0 ;;
      --target)
        if (( $# < 2 )); then usage >&2; exit 2; fi
        target="$2"
        shift
        ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; exit 2 ;;
    esac
    shift
  done
  [[ -d "$target" ]] || die "--target is not an existing directory: $target"
  target="$(cd -- "$target" && pwd -P)"
}

# has_file GLOB: set hit to the first match near the top of the target, or "".
hit=""
has_file() {
  local prune=() dir
  for dir in "${PRUNE_DIRS[@]}"; do prune+=(-o -name "$dir"); done
  prune=("${prune[@]:1}")
  hit="$(find "$target" -mindepth 1 -maxdepth 4 -type d \( "${prune[@]}" \) -prune \
    -o -type f -name "$1" -print -quit)" || die "file detection failed under $target"
  [[ -n "$hit" ]]
}

# module_default ID: print y when a file of that module exists, else n.
module_default() {
  local row
  for row in "${MODULE_FILES[@]}"; do
    if [[ "${row%%:*}" == "$1" ]] && has_file "${row#*:}"; then printf 'y'; return 0; fi
  done
  printf 'n'
}

detect_stacks() {
  local row id glob seen=" "
  for row in "${STACK_TABLE[@]}"; do
    id="${row%%:*}"
    glob="${row#*:}"
    [[ "$seen" == *" $id "* ]] && continue
    if has_file "$glob"; then
      stacks+=("$id")
      seen+="$id "
    fi
  done
}

# Each parse_* takes raw input, sets its normalized value, and returns 1 if invalid.
parse_name() {
  [[ "$1" =~ $NAME_RE ]] || { warn "project name must match $NAME_RE"; return 1; }
  project_name="$1"
}

parse_domains() {
  local raw item items=()
  raw="${1//[[:space:]]/}"
  prod_domains=()
  [[ -n "$raw" ]] || return 0
  IFS=',' read -r -a items <<< "$raw"
  for item in "${items[@]}"; do
    [[ -n "$item" ]] || continue
    item="$(normalize_host "$item")"
    valid_prod_entry "$item" || { warn "$lib_reason"; prod_domains=(); return 1; }
    prod_domains+=("$item")
  done
}

parse_staging() {
  staging_url=""
  [[ -n "$1" ]] || return 0
  staging_guard "$1" ${prod_domains[@]+"${prod_domains[@]}"} || { warn "$lib_reason"; return 1; }
  staging_url="$parsed_url"
}

parse_auth() {
  local allowed
  for allowed in "${AUTH_TYPES[@]}"; do
    if [[ "$1" == "$allowed" ]]; then auth_type="$1"; return 0; fi
  done
  warn "auth type must be one of: $(join_list "${AUTH_TYPES[@]}")"
  return 1
}

parse_yes_no() {
  case "$(lower "$1")" in
    y|yes) yes_no=true ;;
    n|no) yes_no=false ;;
    *) warn "answer y or n"; return 1 ;;
  esac
}

# ask PROMPT DEFAULT PARSER: feed the answer (or DEFAULT if blank) to PARSER
# until it accepts. Non-interactive mode parses DEFAULT once and never reads.
ask() {
  local prompt="$1" default="$2" parser="$3" answer
  if (( interactive == 0 )); then
    "$parser" "$default" || die "invalid default for: $prompt"
    return 0
  fi
  while true; do
    printf '%s: ' "$prompt" >&2
    if ! IFS= read -r answer && [[ -z "$answer" ]]; then
      printf '\n' >&2
      die "no input; rerun with --non-interactive"
    fi
    [[ -n "$answer" ]] || answer="$default"
    "$parser" "$answer" && return 0
  done
}

collect_answers() {
  local default_name row answer hint
  default_name="${target##*/}"
  if (( interactive == 1 )); then
    printf 'Detected stacks: %s\n' "$(stack_summary)" >&2
    printf '%s\n' \
      "Production domains are never actively tested. example.com blocks example.com" \
      "and www.example.com only; *.example.com blocks it and every subdomain." \
      "Staging tests stay off if you leave the staging URL blank. With one, they run" \
      "only when you type /security-check staging: a few requests, up to 20 failed" \
      "logins, and up to 10 incomplete forms." >&2
  fi
  ask "Project name [$default_name]" "$default_name" parse_name
  ask "Production domains, comma-separated (needed for a staging URL)" "" parse_domains
  ask "Staging URL for active tests, https:// or http://localhost (blank for none)" "" parse_staging
  ask "Auth type ($(join_list "${AUTH_TYPES[@]}")) [none]" "none" parse_auth
  for row in "${MODULE_TABLE[@]}"; do
    answer="$(module_default "${row%%:*}")"
    hint="y/N"
    if [[ "$answer" == "y" ]]; then hint="Y/n"; fi
    ask "Enable ${row%%:*} (${row#*:})? [$hint]" "$answer" parse_yes_no
    module_values+=("$yes_no")
  done
}

# flow_list [ITEM...]: YAML flow list of double-quoted strings, [] when empty.
flow_list() {
  local out="" item
  for item in "$@"; do out+="${out:+, }\"$item\""; done
  printf '[%s]' "$out"
}

module_lines() {
  local i row
  for i in "${!MODULE_TABLE[@]}"; do
    row="${MODULE_TABLE[$i]}"
    printf '  # %s\n  %s: %s\n' "${row#*:}" "${row%%:*}" "${module_values[$i]}"
  done
}

# Every interpolated value was validated by a parse_* function or comes from a table.
render_config() {
  cat <<EOF
# security-config.yaml, generated by scripts/setup.sh.
# See security-config.example.yaml for what each key does.

project:
  name: "$project_name"
  # Allowed: js_ts, python, go, dotnet, ruby, docker, terraform.
  detected_stacks: $(flow_list ${stacks[@]+"${stacks[@]}"})
  # Never targets of active scanning. example.com blocks example.com and
  # www.example.com; *.example.com blocks example.com and every subdomain.
  production_domains: $(flow_list ${prod_domains[@]+"${prod_domains[@]}"})
  # The only URL active tests may hit. Empty means no active testing.
  staging_url: "$staging_url"

web_security:
  # One of: $(join_list "${AUTH_TYPES[@]}").
  auth_type: "$auth_type"
  # Paths that accept credentials (brute-force and lockout checks).
  login_endpoints: []
  # Unauthenticated forms (CSRF, validation, abuse checks).
  public_forms: []
  requires_csrf: true
  # X-Frame-Options may be met by CSP frame-ancestors.
  expected_security_headers: $(flow_list "${SECURITY_HEADERS[@]}")

modules:
$(module_lines)

privacy_invariants:
  # Never written to logs, analytics, error trackers, or reports.
  forbidden_in_logs_and_analytics: $(flow_list "${FORBIDDEN_DATA[@]}")
EOF
}

main() {
  local config
  parse_args "$@"
  config="$target/$CONFIG_NAME"
  [[ ! -d "$config" ]] || die "$CONFIG_NAME is a directory"
  if [[ -e "$config" || -L "$config" ]] && (( force == 0 )); then
    die "$CONFIG_NAME exists; rerun with --force to overwrite"
  fi
  detect_stacks
  collect_answers
  tmp_file="$(mktemp "$target/.$CONFIG_NAME.XXXXXX")"
  render_config > "$tmp_file"
  chmod 644 -- "$tmp_file"
  mv -f -- "$tmp_file" "$config"
  tmp_file=""
  printf 'wrote %s\n' "$config"
  printf 'detected stacks: %s\n' "$(stack_summary)"
}

main "$@"
