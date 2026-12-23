#!/usr/bin/env bash
# Check for, and optionally install, the scanners run-scans.sh uses.
# Each missing tool gets the first install method that works here: a package
# manager (brew, winget, scoop, pipx, go, npm), apt-pipx (apt-get installs
# pipx, then pipx installs the tool), or release. release downloads one
# official GitHub release asset pinned in lib/scanner-pins.txt, checks it
# against the SHA-256 pinned there, and copies one binary into ~/.local/bin.
# A mismatch stops the run with nothing installed. No remote script is run.
# --pinned allows only the methods that install a pinned version, release and
# winget, as CI needs; a tool with neither is left for the caller to install.
set -euo pipefail
export LC_ALL=C

lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib"
readonly lib_dir
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$lib_dir/common.sh"

readonly PINS_FILE="$lib_dir/scanner-pins.txt"
readonly BIN_DIR="$HOME/.local/bin"
readonly CURL_OPTS=(-fsSL --proto '=https' --proto-redir '=https' --tlsv1.2)
readonly NOT_NATIVE_NOTE="not native on Windows: run it in WSL or in GitHub Actions CI"
# The methods that install the version pinned in scanner-pins.txt.
readonly PINNED_METHODS=" release winget "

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

# tool|method, in order of preference. docker is never installed here, and
# semgrep is never installed on native Windows, where it does not run.
readonly METHODS=(
  "gitleaks|brew" "gitleaks|winget" "gitleaks|scoop" "gitleaks|go" "gitleaks|release"
  "semgrep|brew" "semgrep|pipx" "semgrep|apt-pipx"
  "trivy|brew" "trivy|winget" "trivy|scoop" "trivy|release"
  "nuclei|brew" "nuclei|scoop" "nuclei|go" "nuclei|release"
  "promptfoo|brew" "promptfoo|npm"
  "garak|pipx" "garak|apt-pipx"
)

# The tools the release method knows, and their GitHub repos.
readonly RELEASE_REPOS=(
  "gitleaks|gitleaks/gitleaks"
  "trivy|aquasecurity/trivy"
  "nuclei|projectdiscovery/nuclei"
)

# winget package ids. nuclei has no winget package.
readonly WINGET_IDS=(
  "gitleaks|Gitleaks.Gitleaks"
  "trivy|AquaSecurity.Trivy"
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

readonly PIN_VERSION_RE='^[0-9]+\.[0-9]+\.[0-9]+$'
readonly PIN_NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]*$'
readonly PIN_SHA256_RE='^[0-9a-f]{64}$'

check_only=0
assume_yes=0
pinned_only=0
target="$PWD"
release_os=""
work=""
tools=()
cmd=()
# Validated pins rows: tool|os|arch|version|asset|sha256|member.
pins=()
pin_version=""
pin_asset=""
pin_sha=""
pin_member=""

# shellcheck disable=SC2317,SC2329  # run by the EXIT trap
cleanup() { if [[ -n "$work" ]]; then rm -rf -- "$work"; fi; }
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: scripts/install-scanners.sh [--check] [--yes] [--pinned] [--target DIR]

  --check       Print the status table and change nothing.
  --yes         Install without asking before each install command or download.
  --pinned      Install only pinned versions: the release and winget methods.
                A tool with neither (semgrep, promptfoo, garak) is not
                installed, and still counts as missing if it is required.
  --target DIR  Project whose security-config.yaml decides the optional
                ai_llm tools (default: current directory).
  -h, --help    Show this help.

Each missing tool is installed with the first method that works here: a
package manager (brew, winget, scoop, pipx, go, npm); apt-pipx, which installs
pipx with apt-get and then runs pipx install; or release, which downloads the
GitHub release asset pinned in scripts/lib/scanner-pins.txt, checks its
SHA-256 against the pinned hash, and copies one binary into ~/.local/bin.
A hash mismatch stops the run with nothing installed. semgrep does not run
natively on Windows: run it in WSL or in GitHub Actions CI.
EOF
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --check) check_only=1 ;;
      --yes) assume_yes=1 ;;
      --pinned) pinned_only=1 ;;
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

have() { command -v "$1" > /dev/null 2>&1; }

# table_get KEY ROW...: print the value of the first "KEY|value" row.
table_get() {
  local key="$1" row
  shift
  for row in "$@"; do
    if [[ "${row%%|*}" == "$key" ]]; then printf '%s' "${row#*|}"; return 0; fi
  done
  return 1
}

# --- pins ---------------------------------------------------------------------

# check_pin TOOL OS ARCH VERSION ASSET SHA256 MEMBER EXTRA: return 1 with
# lib_reason set when the row is malformed or clashes with an earlier row.
check_pin() {
  local tool="$1" os="$2" parch="$3" version="$4" asset="$5" sha="$6" member="$7" row t o a v
  if [[ -z "$member" || -n "$8" ]]; then
    lib_reason="want 7 fields: tool os arch version asset sha256 member"
  elif ! table_get "$tool" "${RELEASE_REPOS[@]}" > /dev/null; then
    lib_reason="unknown tool: $tool"
  elif [[ ! "$os" =~ ^(linux|windows)$ ]]; then
    lib_reason="os must be linux or windows: $os"
  elif [[ ! "$parch" =~ ^(amd64|arm64)$ ]]; then
    lib_reason="arch must be amd64 or arm64: $parch"
  elif [[ ! "$version" =~ $PIN_VERSION_RE ]]; then
    lib_reason="version must be MAJOR.MINOR.PATCH: $version"
  elif [[ ! "$asset" =~ $PIN_NAME_RE || "$asset" != *"$version"* ]]; then
    lib_reason="asset must be a plain file name that contains the version: $asset"
  elif [[ "$asset" != *.tar.gz && "$asset" != *.zip ]]; then
    lib_reason="asset must be a .tar.gz or .zip: $asset"
  elif [[ ! "$sha" =~ $PIN_SHA256_RE ]]; then
    lib_reason="sha256 must be 64 lowercase hex characters"
  elif [[ ! "$member" =~ $PIN_NAME_RE ]]; then
    lib_reason="member must be a plain file name with no slash: $member"
  else
    for row in ${pins[@]+"${pins[@]}"}; do
      IFS='|' read -r t o a v _ <<< "$row"
      [[ "$t" == "$tool" ]] || continue
      if [[ "$o|$a" == "$os|$parch" ]]; then
        lib_reason="duplicate row for $tool $os $parch"
        return 1
      fi
      if [[ "$v" != "$version" ]]; then
        lib_reason="every $tool row must pin the same version"
        return 1
      fi
    done
    return 0
  fi
  return 1
}

# load_pins: read and validate PINS_FILE into pins. Any bad row exits 2.
load_pins() {
  local line n=0 tool os parch version asset sha member extra
  [[ -f "$PINS_FILE" && -r "$PINS_FILE" ]] || die "pins file not readable: $PINS_FILE" 2
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    read -r tool os parch version asset sha member extra <<< "$line"
    check_pin "$tool" "$os" "$parch" "$version" "$asset" "$sha" "$member" "$extra" \
      || die "$PINS_FILE line $n: $lib_reason" 2
    pins+=("$tool|$os|$parch|$version|$asset|$sha|$member")
  done < "$PINS_FILE"
}

# pin_for TOOL: set pin_* from the row for this release os and arch, or return 1.
pin_for() {
  local row
  [[ -n "$release_os" && -n "$arch" ]] || return 1
  for row in ${pins[@]+"${pins[@]}"}; do
    [[ "$row" == "$1|$release_os|$arch|"* ]] || continue
    IFS='|' read -r _ _ _ pin_version pin_asset pin_sha pin_member <<< "$row"
    return 0
  done
  return 1
}

# tool_version TOOL: set pin_version to the tool's pinned version, or return 1.
tool_version() {
  local row
  for row in ${pins[@]+"${pins[@]}"}; do
    [[ "$row" == "$1|"* ]] || continue
    IFS='|' read -r _ _ _ pin_version _ <<< "$row"
    return 0
  done
  return 1
}

# --- status -------------------------------------------------------------------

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

# Native Windows has no semgrep build; it runs in WSL or CI instead.
not_native() { [[ "$1" == "semgrep" && "$platform" == "windows-gitbash" ]]; }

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
  have "$1" || return 0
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
  local row id need purpose note
  printf '%-10s %-9s %-40s %s\n' TOOL STATUS VERSION NEEDED_FOR
  for row in "${tools[@]}"; do
    IFS='|' read -r id need purpose <<< "$row"
    tool_state "$id"
    note=""
    if [[ "$state" != "installed" ]] && not_native "$id"; then
      state=n/a
      note="; $NOT_NATIVE_NOTE"
    fi
    printf '%-10s %-9s %-40s %s (%s)%s\n' "$id" "$state" "$version" "$purpose" "$need" "$note"
  done
}

# --- install ------------------------------------------------------------------

# method_available TOOL METHOD
method_available() {
  if (( pinned_only == 1 )) && [[ "$PINNED_METHODS" != *" $2 "* ]]; then return 1; fi
  case "$2" in
    brew) [[ "$platform" != "windows-gitbash" ]] && have brew ;;
    winget) [[ "$platform" == "windows-gitbash" ]] && have winget && tool_version "$1" ;;
    scoop) [[ "$platform" == "windows-gitbash" ]] && have scoop ;;
    release) pin_for "$1" && have curl && { [[ -n "$PYTHON" ]] || probe_python; } ;;
    apt-pipx) ! have pipx && have apt-get ;;
    *) have "$2" ;;
  esac
}

# install_cmd TOOL MANAGER: fill cmd with the exact install argv.
install_cmd() {
  local winget_id
  case "$2:$1" in
    brew:*|scoop:*|pipx:*) cmd=("$2" install "$1") ;;
    winget:*)
      winget_id="$(table_get "$1" "${WINGET_IDS[@]}")"
      tool_version "$1"
      cmd=(winget install --id "$winget_id" --exact --source winget --version "$pin_version")
      ;;
    go:gitleaks) cmd=(go install github.com/zricethezav/gitleaks/v8@latest) ;;
    go:nuclei) cmd=(go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest) ;;
    npm:promptfoo) cmd=(npm install -g promptfoo) ;;
    *) die "no install command for $1 with $2" ;;
  esac
}

# confirm WHAT QUESTION: ask before installing. No terminal or EOF means no.
confirm() {
  local answer=""
  (( assume_yes == 1 )) && return 0
  if [[ ! -t 0 ]]; then
    printf 'skipped %s: not a terminal; rerun with --yes to install without asking\n' "$1" >&2
    return 1
  fi
  printf '%s [y/N] ' "$2" >&2
  IFS= read -r answer || answer=""
  [[ "$(lower "$answer")" =~ ^(y|yes)$ ]]
}

# install_failed TOOL REASON. REASON may be a helper's "error: ..." line.
install_failed() {
  local reason="${2#error: }"
  printf 'warning: install of %s failed: %s\n' "$1" "${reason%$'\r'}" >&2
}

# run_cmd TOOL ARGV...: run one install command; warn and return 1 on failure.
run_cmd() {
  local id="$1" rc=0
  shift
  printf 'running: %s\n' "$*" >&2
  "$@" || rc=$?
  (( rc == 0 )) && return 0
  install_failed "$id" "$1 exited with $rc"
  return 1
}

install_apt_pipx() {
  local id="$1" uid apt=(apt-get install -y pipx)
  uid="$(id -u)"
  if [[ "$uid" != "0" ]]; then apt=(sudo "${apt[@]}"); fi
  confirm "$id" "Install $id with: ${apt[*]}, then pipx install $id?" || return 0
  run_cmd "$id" "${apt[@]}" || return 0
  run_cmd "$id" pipx install "$id" || return 0
}

# A user-level install lands in BIN_DIR, which a fresh shell may not have on
# PATH. Add it for the rest of this run so the table and exit code see it.
add_bin_dir_to_path() {
  case ":$PATH:" in *":$BIN_DIR:"*) return 0 ;; esac
  printf 'note: add %s to PATH\n' "$BIN_DIR" >&2
  PATH="$BIN_DIR:$PATH"
}

# install_release TOOL: install the pinned release binary into BIN_DIR.
# Nothing touches the network before the user agrees. A SHA-256 mismatch
# exits 1 at once: the pin or the download is wrong, and no later tool runs.
install_release() {
  local id="$1" repo url dest out rc=0
  pin_for "$id"
  repo="$(table_get "$id" "${RELEASE_REPOS[@]}")"
  url="https://github.com/$repo/releases/download/v$pin_version/$pin_asset"
  dest="$BIN_DIR/$pin_member"
  confirm "$id" "Install $id $pin_version from $url (SHA-256 ${pin_sha:0:12}...) into $dest?" || return 0
  mkdir -p -- "$BIN_DIR"
  if [[ -z "$work" ]]; then work="$(mktemp -d)"; fi
  printf 'downloading: %s\n' "$url" >&2
  if ! curl "${CURL_OPTS[@]}" -o "$work/$pin_asset" "$url"; then
    install_failed "$id" "could not download $url"
    return 0
  fi
  out="$("$PYTHON" -I "$lib_dir/release.py" install \
    "$work/$pin_asset" "$pin_sha" "$pin_asset" "$pin_member" "$dest" 2>&1)" || rc=$?
  case "$rc" in
    0) ;;
    3) out="${out#error: }"; die "${out%$'\r'}; nothing installed" 1 ;;
    *) install_failed "$id" "$out"; return 0 ;;
  esac
  printf 'installed: %s %s into %s\n' "$id" "$pin_version" "$dest" >&2
  add_bin_dir_to_path
}

install_tool() {
  local id="$1" row method
  for row in "${METHODS[@]}"; do
    [[ "${row%%|*}" == "$id" ]] || continue
    method="${row#*|}"
    method_available "$id" "$method" || continue
    case "$method" in
      release) install_release "$id" ;;
      apt-pipx) install_apt_pipx "$id" ;;
      *)
        install_cmd "$id" "$method"
        if confirm "$id" "Install $id with: ${cmd[*]}?"; then run_cmd "$id" "${cmd[@]}" || true; fi
        ;;
    esac
    return 0
  done
  local kind=supported
  if (( pinned_only == 1 )); then kind=pinned; fi
  printf '%s: no %s install method found on %s; see %s\n' \
    "$id" "$kind" "$platform" "$(table_get "$id" "${DOCS[@]}")" >&2
}

main() {
  local row id need missing=0
  parse_args "$@"
  detect_platform || die "$lib_reason" 2
  detect_arch
  case "$platform" in
    linux|wsl) release_os=linux ;;
    windows-gitbash) release_os=windows ;;
  esac
  load_pins
  select_tools
  if (( check_only == 1 )); then
    print_table
    exit 0
  fi
  printf 'platform: %s %s\n' "$platform" "${arch:-unknown-arch}" >&2
  for row in "${tools[@]}"; do
    IFS='|' read -r id _ _ <<< "$row"
    usable "$id" && continue
    if not_native "$id"; then
      printf '%s: %s\n' "$id" "$NOT_NATIVE_NOTE" >&2
      continue
    fi
    if [[ "$id" == "docker" ]]; then
      printf 'docker: install Docker Desktop (Docker Engine on Linux) and start it; in WSL, turn on its WSL integration; see %s\n' \
        "$(table_get docker "${DOCS[@]}")" >&2
      continue
    fi
    install_tool "$id"
  done
  hash -r
  # run-scans.sh runs nuclei with -disable-update-check so results only change
  # when templates are updated here, on purpose.
  if usable nuclei && confirm "nuclei templates" "Update nuclei templates with: nuclei -update-templates?"; then
    run_cmd "nuclei templates" nuclei -update-templates || true
  fi
  print_table
  for row in "${tools[@]}"; do
    IFS='|' read -r id need _ <<< "$row"
    if [[ "$need" == "required" ]] && ! not_native "$id" && ! usable "$id"; then missing=1; fi
  done
  exit "$missing"
}

main "$@"
