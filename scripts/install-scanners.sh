#!/usr/bin/env bash
# Check for, and optionally install, the scanners run-scans.sh uses.
# Installs only through package managers (brew, scoop, pipx, go, npm).
# It never downloads and runs a remote script.
set -euo pipefail
export LC_ALL=C

# shellcheck source=lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib/common.sh"

# id|need|needed for. The binary name is the id.
readonly TOOLS=(
  "gitleaks|required|secret scanning"
  "semgrep|required|SAST (OWASP Top 10)"
  "trivy|required|dependency, secret, and IaC scanning"
  "nuclei|required|staging DAST templates"
  "docker|required|OWASP ZAP baseline"
  "promptfoo|optional|LLM red-team evals (ai_llm)"
  "garak|optional|LLM vulnerability probes (ai_llm)"
)

# tool|manager, in order of preference. docker is never installed here.
readonly METHODS=(
  "gitleaks|brew" "gitleaks|scoop" "gitleaks|go"
  "semgrep|brew" "semgrep|pipx"
  "trivy|brew" "trivy|scoop"
  "nuclei|brew" "nuclei|scoop" "nuclei|go"
  "promptfoo|brew" "promptfoo|npm"
  "garak|pipx"
)

readonly DOCS=(
  "gitleaks|https://github.com/gitleaks/gitleaks#installing"
  "semgrep|https://semgrep.dev/docs/getting-started/quickstart"
  "trivy|https://trivy.dev/latest/getting-started/installation/"
  "nuclei|https://docs.projectdiscovery.io/tools/nuclei/install"
  "docker|https://docs.docker.com/get-started/get-docker/"
  "promptfoo|https://www.promptfoo.dev/docs/installation/"
  "garak|https://github.com/NVIDIA/garak#install"
)

check_only=0
assume_yes=0
target="$PWD"
platform=""
tools=()
cmd=()

usage() {
  cat <<'EOF'
Usage: scripts/install-scanners.sh [--check] [--yes] [--target DIR]

  --check       Print the status table and change nothing.
  --yes         Install without asking before each package-manager command.
  --target DIR  Project whose security-config.yaml decides the optional
                ai_llm tools (default: current directory).
  -h, --help    Show this help.
EOF
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --check) check_only=1 ;;
      --yes) assume_yes=1 ;;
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
  [[ -d "$target" ]] || die "--target is not a directory: $target" 2
  target="$(cd -- "$target" && pwd -P)"
}

detect_platform() {
  local kernel version=""
  kernel="$(uname -s)"
  case "$kernel" in
    Darwin) platform=macos ;;
    MINGW*|MSYS*|CYGWIN*) platform=windows-gitbash ;;
    Linux)
      if [[ -r /proc/version ]]; then version="$(lower "$(< /proc/version)")"; fi
      if [[ "$version" == *microsoft* ]]; then platform=wsl; else platform=linux; fi
      ;;
    *) die "unsupported platform: $kernel" 2 ;;
  esac
}

# Optional AI tools are listed only when the config turns on modules.ai_llm.
select_tools() {
  local row ai_llm=false config="$target/security-config.yaml"
  if [[ -e "$config" ]]; then
    config_bool "$config" modules ai_llm
    ai_llm="$cfg_value"
  fi
  for row in "${TOOLS[@]}"; do
    if [[ "$row" == *"|optional|"* && "$ai_llm" != "true" ]]; then continue; fi
    tools+=("$row")
  done
}

docs_url() {
  local row
  for row in "${DOCS[@]}"; do
    if [[ "${row%%|*}" == "$1" ]]; then printf '%s' "${row#*|}"; return 0; fi
  done
}

# tool_state TOOL: set state to installed, broken, or missing, and version to
# the first line of `TOOL --version`. A binary that is on PATH but fails
# --version is broken: Docker Desktop leaves such a stub in WSL distros
# without integration.
state=""
version=""
tool_state() {
  local text="" line rc=0 esc=$'\033'
  state=missing
  version="-"
  command -v "$1" > /dev/null 2>&1 || return 0
  text="$(SEMGREP_ENABLE_VERSION_CHECK=0 "$1" --version 2>&1 < /dev/null)" || rc=$?
  if (( rc == 0 )); then state=installed; else state=broken; fi
  while IFS= read -r line; do
    line="${line%$'\r'}"
    # Drop ANSI color codes and a leading log tag such as "[INF] ".
    while [[ "$line" =~ ^(.*)"$esc"\[[0-9\;]*m(.*)$ ]]; do line="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"; done
    line="${line#\[[A-Z][A-Z][A-Z]\] }"
    if [[ -n "${line//[[:space:]]/}" ]]; then version="${line:0:40}"; return 0; fi
  done <<< "$text"
}

usable() { tool_state "$1"; [[ "$state" == "installed" ]]; }

print_table() {
  local row id need purpose
  printf '%-10s %-9s %-40s %s\n' TOOL STATUS VERSION NEEDED_FOR
  for row in "${tools[@]}"; do
    IFS='|' read -r id need purpose <<< "$row"
    tool_state "$id"
    printf '%-10s %-9s %-40s %s (%s)\n' "$id" "$state" "$version" "$purpose" "$need"
  done
}

manager_available() {
  case "$1" in
    brew) [[ "$platform" != "windows-gitbash" ]] && command -v brew > /dev/null 2>&1 ;;
    scoop) [[ "$platform" == "windows-gitbash" ]] && command -v scoop > /dev/null 2>&1 ;;
    *) command -v "$1" > /dev/null 2>&1 ;;
  esac
}

# install_cmd TOOL MANAGER: fill cmd with the exact install argv.
install_cmd() {
  case "$2:$1" in
    brew:*|scoop:*|pipx:*) cmd=("$2" install "$1") ;;
    go:gitleaks) cmd=(go install github.com/zricethezav/gitleaks/v8@latest) ;;
    go:nuclei) cmd=(go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest) ;;
    npm:promptfoo) cmd=(npm install -g promptfoo) ;;
    *) die "no install command for $1 with $2" ;;
  esac
}

# Ask before running cmd. No terminal or EOF means no.
confirm() {
  local answer=""
  (( assume_yes == 1 )) && return 0
  if [[ ! -t 0 ]]; then
    printf 'skipped %s: not a terminal; rerun with --yes to install without asking\n' "$1" >&2
    return 1
  fi
  printf 'Install %s with: %s? [y/N] ' "$1" "${cmd[*]}" >&2
  IFS= read -r answer || answer=""
  [[ "$(lower "$answer")" =~ ^(y|yes)$ ]]
}

install_tool() {
  local id="$1" row manager
  for row in "${METHODS[@]}"; do
    [[ "${row%%|*}" == "$id" ]] || continue
    manager="${row#*|}"
    manager_available "$manager" || continue
    install_cmd "$id" "$manager"
    confirm "$id" || return 0
    printf 'running: %s\n' "${cmd[*]}" >&2
    "${cmd[@]}" || printf 'warning: install of %s failed\n' "$id" >&2
    return 0
  done
  printf '%s: no supported package manager found on %s; see %s\n' \
    "$id" "$platform" "$(docs_url "$id")" >&2
}

main() {
  local row id need missing=0
  parse_args "$@"
  detect_platform
  select_tools
  if (( check_only == 1 )); then
    print_table
    exit 0
  fi
  printf 'platform: %s\n' "$platform" >&2
  for row in "${tools[@]}"; do
    IFS='|' read -r id _ _ <<< "$row"
    usable "$id" && continue
    if [[ "$id" == "docker" ]]; then
      printf 'docker: install it, or start it and turn on WSL integration; see %s\n' "$(docs_url docker)" >&2
      continue
    fi
    install_tool "$id"
  done
  hash -r
  # run-scans.sh runs nuclei with -disable-update-check so results only change
  # when templates are updated here, on purpose.
  if usable nuclei; then
    cmd=(nuclei -update-templates)
    if confirm "nuclei templates"; then
      printf 'running: %s\n' "${cmd[*]}" >&2
      "${cmd[@]}" || printf 'warning: nuclei template update failed\n' >&2
    fi
  fi
  print_table
  for row in "${tools[@]}"; do
    IFS='|' read -r id need _ <<< "$row"
    if [[ "$need" == "required" ]] && ! usable "$id"; then missing=1; fi
  done
  exit "$missing"
}

main "$@"
