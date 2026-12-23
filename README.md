# cybersec-agent-team

A security review team for Claude Code that you copy into a website or AI SaaS repo. It has five subagents, three scripts that run free scanners, a Bash guard hook, and a GitHub Actions workflow. The agents read your code and the scanner reports, then return one ranked report with a fix diff for each finding. None of them has a file-editing tool, and their instructions forbid changing files without your approval. Four of them can run Bash, so this is a rule they follow, not a sandbox.

## What it checks

Every project gets these checks:

- OWASP Top 10 in your source, such as SQL and NoSQL injection, XSS, CSRF, command injection, path traversal, and insecure deserialization. semgrep runs `p/owasp-top-ten`, `p/security-audit`, and a rule pack for each detected stack.
- Brute force and authentication: rate limits and lockout on login endpoints, user enumeration, password storage, MFA, password reset, sessions, and JWTs.
- Secrets committed to the repo, found with gitleaks.
- Vulnerable dependencies and Docker and Terraform misconfiguration, found with `trivy fs`.
- Security headers, CORS, and cookie flags.
- Staging only: nuclei, the OWASP ZAP baseline, and bounded probes for exposed files and login rate limits.

Optional modules add checks. Turn each one on with `true` under `modules:` in `security-config.yaml`:

- `multi_tenant_saas`: cross-tenant access (IDOR), a tenant id on every query, and per-tenant data and cache separation.
- `api_keys`: issued API keys are hashed at rest, scoped, revocable, rotated, never logged, and rate limited per key.
- `ai_llm`: prompt injection, unsafe rendering of model output, tool-call authorization, system prompt leakage, and spend limits.
- `realtime_voice`: short-lived session tokens, audio retention, transcript handling, and websocket auth.
- `embeddable_widget`: iframe sandboxing, `frame-ancestors`, `postMessage` origin checks, and publishable key scope.
- `server_side_url_fetcher`: SSRF, meaning private and cloud metadata addresses, redirects, and DNS rebinding.

## Quick start

Run these steps from your project root in bash (Git Bash on Windows).

1. If your project already has `.claude/settings.json` or `.gitattributes`, save a copy first, because these commands overwrite it. Afterwards, merge your old entries into the new file. Copy the files:

   ```bash
   src=/path/to/cybersec-agent-team
   cp -R -- "$src/.claude" "$src/scripts" "$src/.gitattributes" \
   	"$src/security-config.example.yaml" "$src/known-safe.example.yaml" .
   mkdir -p -- .github/workflows
   cp -- "$src/.github/workflows/security-ci.yml" .github/workflows/
   ```

2. Add these lines to your `.gitignore`. They keep local config, reports, and env files out of git:

   ```gitignore
   .security-reports/
   .env
   .env.*
   !.env.example
   security-config.yaml
   ```

3. Write `security-config.yaml`. The script detects your stacks, then asks for the project name, production domains, staging URL, auth type, and each module. `--non-interactive` takes every default, and `--force` overwrites an existing file.

   ```bash
   ./scripts/setup.sh
   ```

4. Install the scanners. `--check` prints the status table and changes nothing. Without `--yes`, the script asks before every install command and download. It does not install Docker.

   ```bash
   ./scripts/install-scanners.sh --check
   ./scripts/install-scanners.sh
   ```

The agents follow the rules in `CLAUDE.md`. Copy the sections you want from this repo's `CLAUDE.md` into your project's `CLAUDE.md`.

## Platforms

The scripts and the hook need Python 3 as `python3` or `python`. PyYAML is needed only by `tests/test-agents.sh`.

| Platform | Install order | semgrep |
| --- | --- | --- |
| Windows (Git Bash) | winget, scoop, or go, then the pinned release. nuclei has no winget package. | Does not run natively. Run it in WSL or let CI run it. |
| Linux and WSL | brew, pipx, or go, then `apt-get install pipx`, then the pinned release | Runs |
| macOS | brew | Runs |

gitleaks, trivy, and nuclei run natively in Git Bash. In Git Bash, `install-scanners.sh` shows semgrep as `n/a`, `run-scans.sh` marks it `skipped`, and the `appsec-scanner` agent does the OWASP review by hand. A pinned release goes to `~/.local/bin`, and the script prints a note if that directory is not on `PATH`. The ZAP baseline needs a running Docker: Docker Desktop on Windows and macOS, with WSL integration turned on for WSL.

## Run the team in Claude Code

Start Claude Code with `security-lead` as the main agent:

```bash
claude --agent security-lead
```

As the main agent, `security-lead` starts the specialists in parallel. It can also do this when another session starts it as a subagent, unless it is at Claude Code's nesting limit (`CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH`). There it has no Agent tool, so it does their reviews itself, one after another.

| Agent | Model | Runs when |
| --- | --- | --- |
| `appsec-scanner` | sonnet | Always |
| `auth-logic-auditor` | opus | `auth_type` is not `none`, or `multi_tenant_saas`, `api_keys`, or `server_side_url_fetcher` is on |
| `widget-ai-auditor` | sonnet | `ai_llm`, `realtime_voice`, or `embeddable_widget` is on |
| `dast-staging` | sonnet | You ask for a staging or DAST test and `staging_url` is set |

Ask for a review before each commit. The lead runs a diff scan by default, which covers changed and untracked files. To cover the whole repo, ask for a full scan. To test staging, ask for a staging or DAST test. The lead then starts `dast-staging`, which runs `run-scans.sh --mode staging` against `project.staging_url` only. The lead never runs staging mode itself.

You can also run the scans without Claude:

```bash
bash scripts/run-scans.sh --mode diff              # changed and untracked files, compared with HEAD
bash scripts/run-scans.sh --mode diff --base main  # changes since main
bash scripts/run-scans.sh --mode full              # the whole repo
bash scripts/run-scans.sh --mode staging           # nuclei and ZAP against staging_url only
```

Exit `0` means nothing at or above `--fail-on` (default `HIGH`) and no scanner error. Exit `1` means findings at or above `--fail-on`, or a scanner error. Exit `2` means a usage, config, or staging-guard abort, and no report was written. The last line of output gives the path of `.security-reports/<UTC time>/summary.json`, which holds the totals and each scanner's status. Each scanner's own report is in the same directory.

## The Bash guard hook

`.claude/settings.json` runs `.claude/hooks/pre-bash-guard.sh` before every Bash and PowerShell command Claude runs. The hook denies these Bash commands:

- A `git commit` or `git push` that adds `.env`, `.env.*` other than `.env.example`, `*.pem`, or `*.key`.
- A `git commit` or `git push` whose diff matches a built-in secret pattern, such as an AWS access key, a private key, or a GitHub, Slack, or Stripe token. When gitleaks is installed, a gitleaks finding is also a deny.
- An active scanner (nuclei, ZAP, sqlmap, nikto, ffuf, or gobuster) aimed at a host that `production_domains` blocks.

An active scanner's URL must also point at the `staging_url` host itself.

The hook fails closed. Unparseable input, a missing `security-config.yaml` for a scanner command, or a target it cannot read is a deny. An internal error exits 2, which blocks the call.

The hook reads only the command text and the repo as it is before the command runs. It does not see inside scripts the command runs, or files the same command writes before it commits. It parses Bash only, so it denies any PowerShell command that mentions `git commit`, `git push`, or a scanner, and Claude reruns it with the Bash tool.

## CI

`.github/workflows/security-ci.yml` has two jobs:

- `scan` runs on every pull request and on every push to `main`. It installs semgrep 1.190.0 with pipx, then runs `install-scanners.sh --pinned --yes`. On the runner, that installs gitleaks, trivy, and nuclei only from the releases pinned by SHA-256 in `scripts/lib/scanner-pins.txt`. It then runs `setup.sh --non-interactive` and `run-scans.sh --mode full`. The job fails on a CRITICAL or HIGH finding or a scanner error.
- `staging-dast` runs every Monday at 04:23 UTC, or when you click **Run workflow** in the **Actions** tab. It runs only when the `STAGING_URL` variable is set. It writes a config from `STAGING_URL` and `PRODUCTION_DOMAINS`, then runs `run-scans.sh --mode staging`.

Set the variables in **Settings** > **Secrets and variables** > **Actions** > **Variables**:

- `STAGING_URL`: the staging URL. Leave it unset to skip the DAST job.
- `PRODUCTION_DOMAINS`: required when `STAGING_URL` is set. Without it, the job stops before any scan. Use a comma-separated list, such as `example.com,*.internal.example.com`.

Before any request, the staging guard in `scripts/lib/common.sh` checks both variables. The job stops with exit 2 if `PRODUCTION_DOMAINS` has an invalid entry, if `STAGING_URL` is neither `https://` nor `http://` on `localhost` or `127.0.0.1`, or if its host is one that `PRODUCTION_DOMAINS` blocks. A wrong `STAGING_URL` therefore cannot send a scan to a listed production host.

Each job uploads `.security-reports/` as an artifact that GitHub keeps for 14 days, even when the scan fails. The reports are redacted before they are saved. The workflow grants no permissions at the top level and `contents: read` per job. Every `uses:` action is pinned to a full 40-character commit SHA with a version comment.

## Suppress false positives with known-safe.yaml

Copy `known-safe.example.yaml` to `known-safe.yaml` and commit it, so every suppression goes through code review. The `security-lead` agent applies it when it triages findings. `run-scans.sh` and CI do not read it.

Every entry needs all five fields: `id`, `rule_or_file`, `reason`, `approved_by`, and `expires_on`. `rule_or_file` names one rule, as `<scanner>:<rule>`, or one file path. A wildcard-only value such as `*` is invalid. `expires_on` is a quoted `YYYY-MM-DD` date, set in the future when you add the entry. On or after that date, the entry suppresses nothing and its finding is reported again. The lead lists expired and invalid entries by `id`.

```yaml
entries:
  - id: "KS-0001"
    rule_or_file: "tests/fixtures/fake-credentials.json"
    reason: "Test fixture with dummy keys that are not valid anywhere."
    approved_by: "security-lead"
    expires_on: "2027-06-30"
```

## Safety rules

- Active tests go only to `project.staging_url`. An empty `staging_url` means no active testing.
- `staging_url` must be `https://`. Plain `http://` is allowed only for `localhost` and `127.0.0.1`.
- `production_domains` blocks hosts by lowercase name. `example.com` blocks `example.com` and `www.example.com`. `*.example.com` blocks `example.com` and every subdomain. The guard checks the target immediately before each active run.
- Reports never hold secret values. gitleaks runs with `--redact` and nuclei with `-omit-raw`. Matched source and HTTP traffic are stripped before a report is saved to `.security-reports/`.
