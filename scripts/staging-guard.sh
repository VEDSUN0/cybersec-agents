#!/usr/bin/env bash
# Print project.staging_url if active tests may run against it, or stop.
# Exit 2, with the reason on stderr, when the URL is empty, invalid, or covered
# by project.production_domains. Run it right before every batch of requests.
#
# Usage: scripts/staging-guard.sh [CONFIG]   (default: ./security-config.yaml)
set -euo pipefail
export LC_ALL=C

# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib/common.sh"

(( $# <= 1 )) || die "usage: staging-guard.sh [CONFIG]" 2
load_staging_config "${1:-security-config.yaml}"
printf '%s\n' "$parsed_url"
