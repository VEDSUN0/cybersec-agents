# Repo security standards

These rules apply to every agent and person who edits this repo. A change that breaks one is not done.

## Shell scripts

- Start every script with `#!/usr/bin/env bash` and `set -euo pipefail`.
- Quote every variable expansion: `"$var"`, `"${arr[@]}"`, `"$(cmd)"`.
- Never use `eval`.
- Never pipe a download into a shell (`curl ... | sh`, `wget ... | bash`).
- Never `source` or `.` a file a user or a scanned repo can write.
- Use `printf`, not `echo`, to print data.
- Use `[[ ]]` for tests.
- Put `--` before path arguments to `rm`, `mv`, `cp`, `mkdir`, and `chmod`.
- Declare a `local` and assign a command substitution on separate lines, so a failure is not masked.
- Create temp files and directories with `mktemp`. Remove them with a `trap` on `EXIT`.
- Write output to a temp file first, then `mv` it into place.
- Every script must pass `bash -n` and `shellcheck` with no warnings.

## Input validation

- Validate every URL, hostname, and path at the boundary, before first use.
- Validate with an allowlist regex. Do not try to strip bad characters out.
- Lowercase hostnames before you compare them.
- Reject URLs that carry userinfo (`@`), a query, a fragment, or whitespace.
- Resolve paths with `cd -- "$dir" && pwd -P` before use. Reject any path that resolves outside the target directory.
- Once a value is validated, pass the validated copy. Do not re-read the raw input.

## Fail closed

- Unknown flags, invalid values, and missing input stop the script with a non-zero exit.
- Never fall back to a permissive default when input is invalid.
- Never write a partial config or report. Write all of it or none of it.
- Print errors to stderr with an `error:` prefix.

## Active testing

- Active testing means DAST, fuzzing, brute force, crawling with payloads, and any request meant to change state or trigger a fault.
- Run active tests only against `project.staging_url` in `security-config.yaml`.
- An empty `staging_url` means no active testing at all.
- `staging_url` must be `https://`. Plain `http://` is allowed only for `localhost` and `127.0.0.1`.
- Never send active tests to a host that `project.production_domains` blocks. Compare hostnames lowercased, with one trailing dot removed:
  - `example.com` blocks `example.com` and `www.example.com`. Other subdomains, such as `staging.example.com`, are allowed.
  - `*.example.com` blocks every subdomain at any depth, and `example.com` itself.
  - Any other entry shape is a config error. Stop.
- `scripts/lib/common.sh` (`prod_match`, `staging_guard`) is the only implementation of this rule. Do not reimplement it.
- Check the target host against `production_domains` immediately before each active run, not only at setup.
- Passive reads of production (public headers, TLS settings, DNS) are allowed.

## Secrets and private data

- Never print, log, or write a secret to a report, a commit, or a terminal.
- Never write the data types listed in `privacy_invariants` into reports. Redact them and report the location instead.
- Reports must never contain secret values. Run scanners in redacting mode (`gitleaks --redact`, `nuclei -omit-raw`), and strip fields that copy matched source or HTTP traffic before a report is saved to `.security-reports/`: semgrep `extra.lines`, `extra.metavars`, `extra.dataflow_trace`, `extra.fix`; nuclei `request`, `response`, `curl-command`, `extracted-results`; ZAP `evidence`, `otherinfo`.
- Keep `.env` files, `security-config.yaml`, and `.security-reports/` out of git.

## Known-safe entries

- Commit `known-safe.yaml`. Every suppression goes through code review.
- Every entry in `known-safe.yaml` needs all five fields: `id`, `rule_or_file`, `reason`, `approved_by`, `expires_on`.
- `expires_on` is a quoted `YYYY-MM-DD` date in the future when the entry is added.
- An expired entry is ignored and its finding is reported again.
- `rule_or_file` must name one rule or one file. A wildcard-only value such as `*` is invalid.

## Layout

- `.gitignore`: keeps secrets, local config, reports, and OS and editor files out of git.
- `security-config.example.yaml`: reference config. Documents every key the agents read.
- `known-safe.example.yaml`: reference false-positive allowlist.
- `scripts/setup.sh`: detects the stack and writes `security-config.yaml` into the target project.
- `scripts/install-scanners.sh`: checks for, and installs through package managers, gitleaks, semgrep, trivy, nuclei, docker, and the optional LLM tools. `--check` changes nothing.
- `scripts/run-scans.sh`: runs the scanners in `diff`, `full`, or `staging` mode and writes reports and `summary.json` to `.security-reports/<UTC time>/`.
- `scripts/lib/common.sh`: shared shell helpers. The production-domain rule, staging URL validation, and the `security-config.yaml` reader live here.
- `scripts/lib/summarize.py`: parses scanner reports, redacts them, maps severities, and writes `summary.json`. Standard library only.
- `tests/test-scripts.sh`: hermetic tests for the scripts. Run `bash tests/test-scripts.sh`.
- `CLAUDE.md`: these standards.
