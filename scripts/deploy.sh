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
Usage: scripts/deploy.sh --target DIR [--dry-run]

  --target DIR  Project to copy the agents, hook, and scripts into.
  --dry-run     Print what would change and write nothing.
  -h, --help    Show this help.

Your own files are never overwritten. .claude/settings.json, .gitignore, and
.gitattributes are added to, not replaced. Run it again to update: only files
that are unchanged since the last deploy are replaced.

Exit codes: 0 done, 1 a file is in the way (nothing was written), 2 usage.
USAGE
}

target=""
args=()
while (( $# > 0 )); do
  case "$1" in
    --target)
      if (( $# < 2 )); then usage >&2; exit 2; fi
      target="$2"
      shift
      ;;
    --dry-run) args+=("$1") ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
if [[ -z "$target" ]]; then usage >&2; exit 2; fi
[[ -d "$target" ]] || die "--target is not a directory: $target" 2
target="$(cd -- "$target" && pwd -P)"
source_dir="$(cd -- "$lib_dir/../.." && pwd -P)"
[[ "$target" != "$source_dir" ]] || die "--target is this repo; name the project to protect" 2
find_python
"$PYTHON" -I "$lib_dir/deploy.py" "$source_dir" "$target" ${args[@]+"${args[@]}"}
