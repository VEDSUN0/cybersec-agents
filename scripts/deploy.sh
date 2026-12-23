#!/usr/bin/env bash
# Copy the security team into another project, or update a copy made earlier.
# Checks everything first and writes nothing if any file would be lost.
set -euo pipefail
export LC_ALL=C

lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib"
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$lib_dir/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/deploy.sh --target DIR [--guard on|off] [--dry-run] [--non-interactive]

  --target DIR       Project to copy the agents, hook, and scripts into.
  --guard on|off     Turn the always-on guard on or off without being asked.
  --dry-run          Print what would change and write nothing.
  --non-interactive  Ask nothing. The guard stays as it is, which is off at first.
  -h, --help         Show this help.

It asks whether you want the guard, lists every file it would write, and writes
only after you say yes. Your own files are never overwritten.
.claude/settings.json, .gitignore, and .gitattributes are added to, not
replaced. Run it again to update, or to change your answer about the guard: only
files that are unchanged since the last deploy are replaced.

Exit codes: 0 done or you said no, 1 nothing was written because of a problem, 2 usage.
USAGE
}

explain() {
  cat >&2 <<'TEXT'

What you are adding:

  /security-check   Reviews code and changes nothing. Runs only when you type it.
  /security-fix     Explains each problem and its fix, then asks before it changes
                    a file. Runs only when you type it.
  Staging tests     Send a few test requests to a test copy of your site. Off until
                    you run scripts/setup.sh and give it a staging URL.

  The guard         Optional, and the only part that is always on. Before Claude
                    runs a command in this project, the guard:
                      - blocks a commit or push that contains a password or key;
                      - blocks known attack tools, except on your staging site;
                      - asks you before a command that can delete or change a
                        live database.
                    It never changes a file, and it does not see commands that you
                    type in your own terminal.

TEXT
}

# yes_no PROMPT DEFAULT: return 0 for yes, 1 for no. DEFAULT is y or n.
yes_no() {
  local answer
  while true; do
    printf '%s ' "$1" >&2
    if ! IFS= read -r answer && [[ -z "$answer" ]]; then
      printf '\n' >&2
      die "no answer, so nothing was written; rerun with --non-interactive to skip the questions"
    fi
    case "$(lower "${answer:-$2}")" in
      y|yes) return 0 ;;
      n|no) return 1 ;;
    esac
    printf 'answer y or n\n' >&2
  done
}

target=""
guard=""
dry=0
interactive=1
while (( $# > 0 )); do
  case "$1" in
    --target|--guard)
      if (( $# < 2 )); then usage >&2; exit 2; fi
      if [[ "$1" == "--target" ]]; then target="$2"; else guard="$2"; fi
      shift
      ;;
    --dry-run) dry=1 ;;
    --non-interactive) interactive=0 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
if [[ -z "$target" ]]; then usage >&2; exit 2; fi
case "$guard" in ""|on|off) ;; *) die "--guard must be on or off" 2 ;; esac
[[ -d "$target" ]] || die "--target is not a directory: $target" 2
target="$(cd -- "$target" && pwd -P)"
source_dir="$(cd -- "$lib_dir/../.." && pwd -P)"
[[ "$target" != "$source_dir" ]] || die "--target is this repo; name the project to protect" 2
find_python

if (( interactive == 1 && dry == 0 )); then
  explain
  if [[ -z "$guard" ]]; then
    guard=off
    if grep -qs -- 'pre-bash-guard.sh' "$target/.claude/settings.json"; then
      if yes_no "The guard is on. Keep it on? [Y/n]" y; then guard=on; fi
    elif yes_no "Turn on the guard? [y/N]" n; then
      guard=on
    fi
  fi
fi
args=("$source_dir" "$target")
if [[ -n "$guard" ]]; then args+=("--guard-$guard"); fi
if (( interactive == 1 || dry == 1 )); then
  changes="$("$PYTHON" -I "$lib_dir/deploy.py" "${args[@]}" --dry-run)"
  printf '%s\n' "$changes"
  if (( dry == 1 )) || [[ "$changes" == "already up to date" ]]; then exit 0; fi
  if ! yes_no "Write these files to $target? [y/N]" n; then
    printf 'Nothing was changed.\n'
    exit 0
  fi
fi
"$PYTHON" -I "$lib_dir/deploy.py" "${args[@]}"
