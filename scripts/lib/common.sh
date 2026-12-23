# shellcheck shell=bash
# The globals set here (lib_reason, parsed_url, cfg_value, PYTHON,
# ...) are this library's outputs, read by the scripts that source it.
# shellcheck disable=SC2034
# Shared helpers for scripts/*.sh. Source it; do not run it.
# Callers set `set -euo pipefail` and `LC_ALL=C` before sourcing.
#
# Functions that validate return 1 on bad input and leave the reason in
# lib_reason, so each caller can print it in its own format.

readonly DOMAIN_RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
readonly IPV4_RE='^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
readonly URL_RE='^(https?)://([^/:]+)(:([0-9]{1,5}))?(/.*)?$'
readonly PATH_RE='^/[A-Za-z0-9._~/-]*$'

lib_reason=""
parsed_url=""
parsed_host=""
cfg_kind=""
cfg_value=""
cfg_items=()
prod_entries=()
PYTHON=""

# die MESSAGE [EXIT_CODE]
die() { printf 'error: %s\n' "$1" >&2; exit "${2:-1}"; }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Lowercase and drop one trailing dot ("Example.COM." -> "example.com").
normalize_host() {
  local host
  host="$(lower "$1")"
  printf '%s' "${host%.}"
}

valid_domain() { (( ${#1} <= 253 )) && [[ "$1" =~ $DOMAIN_RE ]]; }

valid_host() {
  local octet octets=()
  [[ "$1" == "localhost" ]] && return 0
  valid_domain "$1" && return 0
  [[ "$1" =~ $IPV4_RE ]] || return 1
  IFS='.' read -r -a octets <<< "$1"
  for octet in "${octets[@]}"; do
    (( 10#$octet <= 255 )) || return 1
  done
}

# A production_domains entry is "domain" or "*.domain", already normalized.
valid_prod_entry() {
  local domain="${1#\*.}"
  if valid_domain "$domain"; then return 0; fi
  lib_reason="invalid production_domains entry: $1 (use example.com or *.example.com)"
  return 1
}

# prod_match HOST ENTRY...: return 0 (blocked) when HOST is covered by an entry.
#   example.com    blocks example.com and www.example.com only.
#   *.example.com  blocks every subdomain at any depth, and the apex too:
#                  a wildcard says "all of this zone is production", so we fail closed.
prod_match() {
  local host entry domain
  host="$(normalize_host "$1")"
  shift
  for entry in "$@"; do
    entry="$(normalize_host "$entry")"
    if [[ "$entry" == "*."* ]]; then
      domain="${entry#\*.}"
      if [[ "$host" == "$domain" || "$host" == *".$domain" ]]; then
        lib_reason="host $host is covered by production entry $entry"
        return 0
      fi
    elif [[ "$host" == "$entry" || "$host" == "www.$entry" ]]; then
      lib_reason="host $host matches production entry $entry"
      return 0
    fi
  done
  return 1
}

# parse_staging_url URL: on success set parsed_url and parsed_host.
# https:// may target a hostname, localhost, or IPv4. http:// only localhost or 127.0.0.1.
# No userinfo, query, fragment, or whitespace; path limited to PATH_RE.
parse_staging_url() {
  local scheme host port path
  parsed_url=""
  parsed_host=""
  if [[ ! "$1" =~ $URL_RE ]]; then
    lib_reason="staging URL must be https://host[:port][/path] or http://localhost[:port][/path]"
    return 1
  fi
  scheme="${BASH_REMATCH[1]}"
  host="${BASH_REMATCH[2]}"
  port="${BASH_REMATCH[4]}"
  path="${BASH_REMATCH[5]}"
  host="$(normalize_host "$host")"
  if ! valid_host "$host"; then
    # The raw host is not echoed: userinfo can carry a credential.
    lib_reason="staging host must be a hostname, localhost, or IPv4 (no userinfo, query, or fragment)"
    return 1
  fi
  if [[ "$scheme" == "http" && "$host" != "localhost" && "$host" != "127.0.0.1" ]]; then
    lib_reason="http:// is allowed only for localhost and 127.0.0.1; use https:// for $host"
    return 1
  fi
  if [[ -n "$port" ]]; then
    if (( 10#$port < 1 || 10#$port > 65535 )); then
      lib_reason="port out of range: $port"
      return 1
    fi
    port=":$((10#$port))"
  fi
  if [[ -n "$path" && ! "$path" =~ $PATH_RE ]]; then
    lib_reason="staging path may only use A-Z a-z 0-9 . _ ~ / - (no query, fragment, or whitespace)"
    return 1
  fi
  parsed_host="$host"
  parsed_url="$scheme://$host$port$path"
}

# staging_guard URL ENTRY...: return 0 only when URL is a valid staging target
# that no production entry covers. With no entry, only this computer is allowed. Sets parsed_url and parsed_host.
staging_guard() {
  local url="$1"
  shift
  if [[ -z "$url" ]]; then
    lib_reason="staging_url is empty, so active testing is disabled"
    return 1
  fi
  parse_staging_url "$url" || return 1
  if (( $# == 0 )) && [[ "$parsed_host" != "localhost" && "$parsed_host" != "127.0.0.1" ]]; then
    lib_reason="production_domains is empty, so nothing shows that $parsed_host is not the live site; list the live hosts first"
    return 1
  fi
  if prod_match "$parsed_host" "$@"; then return 1; fi
}

# --- security-config.yaml reader -------------------------------------------
# Reads only the subset setup.sh writes and security-config.example.yaml uses:
#   section:                  top-level, no value
#     key: "string"           no " or \ inside the quotes
#     key: true | false
#     key: ["a", "b"] | []
#     key:                    followed by deeper lines of: - "item"
# Full-line comments and a trailing " # comment" are ignored. Anything else in
# the section being read stops the script (exit 2): a misread config must not
# silently become a permissive one.

readonly CFG_QSTR='"[^"\\]*"'
readonly CFG_TAIL='([[:space:]]+#.*)?[[:space:]]*$'
readonly CFG_SECTION_RE='^([a-z_][a-z0-9_]*):'"$CFG_TAIL"
readonly CFG_KEY_RE='^  ([a-z_][a-z0-9_]*):(.*)$'
readonly CFG_ITEM_RE='^[[:space:]]{4,}-[[:space:]]+('"$CFG_QSTR"')'"$CFG_TAIL"
readonly CFG_SCALAR_RE='^[[:space:]]*('"$CFG_QSTR"'|true|false)'"$CFG_TAIL"
readonly CFG_FLOW_RE='^[[:space:]]*\[([^]]*)\]'"$CFG_TAIL"
readonly CFG_FLOW_ITEM_RE='^[[:space:]]*('"$CFG_QSTR"')[[:space:]]*(,(.*))?$'
readonly CFG_EMPTY_RE='^[[:space:]]*(#.*)?$'

# cfg_read FILE SECTION KEY: set cfg_kind (scalar|list), cfg_value, cfg_items.
cfg_read() {
  local file="$1" section="$2" key="$3" line="" current="" found=0 in_block=0 collect=0
  local where="$file: $section.$key" line_key line_value
  cfg_kind=""
  cfg_value=""
  cfg_items=()
  [[ -f "$file" && -r "$file" ]] || die "config not readable: $file" 2
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    if [[ "$line" =~ ^[^[:space:]] ]]; then
      current=""
      if [[ "$line" =~ $CFG_SECTION_RE ]]; then current="${BASH_REMATCH[1]}"; fi
      in_block=0
      continue
    fi
    [[ "$current" == "$section" ]] || continue
    if [[ "$line" =~ $CFG_KEY_RE ]]; then
      line_key="${BASH_REMATCH[1]}"
      line_value="${BASH_REMATCH[2]}"
      # Only a key with no value on its line may own "- item" lines.
      in_block=0
      collect=0
      if [[ "$line_value" =~ $CFG_EMPTY_RE ]]; then in_block=1; fi
      [[ "$line_key" == "$key" ]] || continue
      (( found == 0 )) || die "duplicate key in $where" 2
      found=1
      cfg_parse_value "$line_value" "$where"
      if [[ "$cfg_kind" == "block" ]]; then collect=1; fi
      continue
    fi
    if [[ "$line" =~ $CFG_ITEM_RE ]]; then
      (( in_block == 1 )) || die "list item under a key that already has a value in section $section of $file: $line" 2
      if (( collect == 1 )); then
        cfg_value="${BASH_REMATCH[1]}"
        cfg_items+=("${cfg_value:1:${#cfg_value}-2}")
      fi
      continue
    fi
    die "unsupported line in section $section of $file: $line" 2
  done < "$file"
  (( found == 1 )) || die "missing key $where" 2
  if [[ "$cfg_kind" == "block" ]]; then
    (( ${#cfg_items[@]} > 0 )) || die "list has no items (use [] for empty): $where" 2
    cfg_kind="list"
    cfg_value=""
  fi
}

# cfg_parse_value RAW WHERE: classify the text after "key:".
cfg_parse_value() {
  local raw="$1" rest
  if [[ "$raw" =~ $CFG_SCALAR_RE ]]; then
    cfg_kind="scalar"
    cfg_value="${BASH_REMATCH[1]}"
    if [[ "$cfg_value" == \"* ]]; then cfg_value="${cfg_value:1:${#cfg_value}-2}"; fi
  elif [[ "$raw" =~ $CFG_FLOW_RE ]]; then
    cfg_kind="list"
    rest="${BASH_REMATCH[1]}"
    [[ "$rest" =~ ^[[:space:]]*$ ]] && return 0
    while true; do
      [[ "$rest" =~ $CFG_FLOW_ITEM_RE ]] || die "unsupported flow list in $2" 2
      cfg_value="${BASH_REMATCH[1]}"
      cfg_items+=("${cfg_value:1:${#cfg_value}-2}")
      [[ -n "${BASH_REMATCH[2]}" ]] || break
      rest="${BASH_REMATCH[3]}"
    done
    cfg_value=""
  elif [[ "$raw" =~ $CFG_EMPTY_RE ]]; then
    cfg_kind="block"
  else
    die "unsupported value in $2" 2
  fi
}

# config_scalar FILE SECTION KEY: set cfg_value to a string or true/false.
config_scalar() {
  cfg_read "$@"
  [[ "$cfg_kind" == "scalar" ]] || die "expected a single value, got a list: $1: $2.$3" 2
}

# config_list FILE SECTION KEY: set cfg_items to the list items.
config_list() {
  cfg_read "$@"
  [[ "$cfg_kind" == "list" ]] || die "expected a list: $1: $2.$3" 2
}

# load_staging_config FILE: set prod_entries, parsed_url, and parsed_host, or stop
# with exit 2 when active tests may not run.
load_staging_config() {
  local entry
  prod_entries=()
  config_list "$1" project production_domains
  for entry in ${cfg_items[@]+"${cfg_items[@]}"}; do
    entry="$(normalize_host "$entry")"
    valid_prod_entry "$entry" || die "staging guard: $lib_reason" 2
    prod_entries+=("$entry")
  done
  config_scalar "$1" project staging_url
  staging_guard "$cfg_value" ${prod_entries[@]+"${prod_entries[@]}"} \
    || die "staging guard: $lib_reason" 2
}

# find_python: set PYTHON to the first interpreter that can import json, or stop.
# Probes run, not just lookups: on Windows "python3" can be a Store stub.
find_python() {
  local cand
  for cand in python3 python; do
    if command -v "$cand" > /dev/null 2>&1 && "$cand" -I -c 'import json' > /dev/null 2>&1; then
      PYTHON="$cand"
      return 0
    fi
  done
  die "no working python3 or python found on PATH" 2
}
