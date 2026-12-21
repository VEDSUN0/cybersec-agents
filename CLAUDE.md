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
- Reports must never contain secret values. Run scanners in redacting mode (`gitleaks --redact`, `nuclei -omit-raw`), and strip fields that copy matched source or HTTP traffic before a report is saved to `.security-reports/`: semgrep `extra.lines`, `extra.metavars`, `extra.dataflow_trace`, `extra.fix`; nuclei `request`, `response`, `curl-command`, `extracted-results`; trivy `Code`, `Match`, `CauseMetadata.Code`; ZAP `evidence`, `otherinfo`.
- Keep `.env` files, `security-config.yaml`, and `.security-reports/` out of git.

## Installing scanners

- `scripts/install-scanners.sh` asks before every install command and before any download. `--yes` is the only way to skip the question. With no terminal and no `--yes`, it installs nothing.
- Install with a package manager first: brew, winget, scoop, pipx, go, or npm.
- When no package manager can install gitleaks, trivy, or nuclei, the script downloads one official GitHub release asset. Its version and SHA-256 are pinned in `scripts/lib/scanner-pins.txt`. The script reads and validates that file and never sources it. A malformed row stops the script (exit 2) before any download.
- A pinned hash is reviewed in a PR. A release's own checksums file comes from the same place as the asset, so whoever can replace the asset can replace that file too. A hash pinned in this repo would also have to get past code review.
- A SHA-256 mismatch stops the run at once (exit 1). Nothing is installed for that tool and no later tool is tried. Do not retry with another source.
- The release binary is the one archive member named in the pins row, written to `~/.local/bin` through a temp file. Nothing else in the archive is extracted.
- winget installs use the version pinned in `scripts/lib/scanner-pins.txt`. brew, scoop, pipx, go, and npm install their current version.
- `--pinned` allows only the release and winget methods. CI uses it, and installs semgrep with a pinned `pipx install semgrep==<version>`.
- The ZAP image is pinned by digest in `ZAP_IMAGE` in `scripts/run-scans.sh`. Bump it in a reviewed PR.
- To bump a pinned version: copy each asset's hash from that release's official `*_checksums.txt`, list the archive (`tar -tzf` or `unzip -l`) to confirm the member name, change every row of that tool, and get the change reviewed in a PR.
- Platforms:
  - macOS uses brew. There are no macOS release pins.
  - Linux and WSL use brew, pipx, or go, then `apt-get install pipx` for pipx tools, then the pinned linux release.
  - Native Windows (Git Bash) uses winget, scoop, or go, then the pinned windows release. nuclei has no winget package.
  - semgrep does not run natively on Windows. On Git Bash, `install-scanners.sh` shows it as `n/a` and does not count it as missing, and `run-scans.sh` marks it `skipped`. Run semgrep in WSL or in GitHub Actions CI.
  - The OWASP ZAP baseline needs a running Docker: Docker Desktop on Windows and macOS, with WSL integration turned on for WSL.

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
- `scripts/install-scanners.sh`: checks for and installs gitleaks, semgrep, trivy, nuclei, docker, and the optional LLM tools, as "Installing scanners" describes. `--check` prints the status table and changes nothing.
- `scripts/run-scans.sh`: runs the scanners in `diff`, `full`, or `staging` mode and writes reports and `summary.json` to `.security-reports/<UTC time>/`.
- `scripts/lib/common.sh`: shared shell helpers. The production-domain rule, staging URL validation, and the `security-config.yaml` reader live here.
- `scripts/lib/summarize.py`: parses scanner reports, redacts them, maps severities, and writes `summary.json`. Standard library only.
- `scripts/lib/scanner-pins.txt`: pinned version, asset, SHA-256, and binary name of each release download, per tool, OS, and CPU.
- `scripts/lib/release.py`: checks a downloaded asset against its pinned SHA-256 (exit 3 on a mismatch), then writes the one named binary out of the `.tar.gz` or `.zip` atomically. Standard library only.
- `.github/workflows/security-ci.yml`: CI. The `scan` job runs `run-scans.sh --mode full` on every pull request and push to `main`. The `staging-dast` job runs `--mode staging` weekly and on demand, only when the `STAGING_URL` repository variable is set, and only after the staging guard accepts it against `PRODUCTION_DOMAINS`. Actions are pinned to commit SHAs, and permissions are `contents: read`.
- `README.md`: the adoption guide.
- `.claude/settings.json`: registers `.claude/hooks/pre-bash-guard.sh` as a `PreToolUse` hook on every Bash and PowerShell call.
- `.claude/hooks/pre-bash-guard.sh`: denies a `git commit` or `git push` that would add a blocked file name (`.env`, `.env.*` but not `.env.example`, `*.pem`, `*.key`) or a secret pattern, and, when gitleaks is installed, one it reports. Also denies an active scanner aimed at a host `production_domains` blocks, using `prod_match` from `common.sh`, or at any URL host other than the `staging_url` host. It parses only Bash, so it denies any PowerShell command that mentions `git commit`, `git push`, or a scanner. It fails closed: unparseable input, missing config, or a target it cannot read is a deny, and any internal error exits 2.
- `.claude/agents/`: the Claude Code subagents. `security-lead` runs the scans and fans out to `appsec-scanner`, `auth-logic-auditor`, `widget-ai-auditor`, and `dast-staging`. No agent may write or edit files.
- `tests/test-scripts.sh`: hermetic tests for the scripts. Run `bash tests/test-scripts.sh`.
- `tests/test-agents.sh`: validates the agent files (frontmatter, model, tools, description length, no secrets or placeholders). Needs PyYAML. Run `bash tests/test-agents.sh`.
- `tests/test-hooks.sh`: hermetic tests that pipe PreToolUse payloads into the Bash guard hook. Run `bash tests/test-hooks.sh`.
- `CLAUDE.md`: these standards.
