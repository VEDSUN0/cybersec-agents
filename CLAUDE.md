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

## Security team rules

Active testing, secrets, and known-safe entries are covered by the rules the agents ship with:

@.claude/security-rules.md

## No outside tools

- A person who uses this repo installs nothing else. Everything runs on bash, git, and the Python 3 standard library.
- Do not add a script that downloads or installs something, or an agent instruction that asks for it.
- The hook uses gitleaks if it is already on `PATH`. It must work fully without it.

## Layout

- `.gitignore`: keeps secrets, local config, reports, and OS and editor files out of git.
- `security-config.example.yaml`: reference config. Documents every key the agents read.
- `known-safe.example.yaml`: reference false-positive allowlist.
- `scripts/setup.sh`: detects the stack and writes `security-config.yaml` into the target project.
- `scripts/deploy.sh`, `scripts/lib/deploy.py`: copy the team into another project, or update a copy. They register the guard hook only if the user says yes, and write nothing until the user confirms. Never overwrite a file the project owns or edited. A new file that projects need goes in `FILES` in `deploy.py`.
- `scripts/lib/firebase_check.py`: finds open Firestore, Storage, and Realtime Database rules and weak Firebase Hosting config. Used by `security_scan.py`. Standard library only.
- `scripts/security_scan.py`: the built-in scan for secrets and open Firebase rules, in `diff`, `full`, or `history` mode. `--pushed` finds where the feature just pushed began. Never prints a secret. Its `SECRETS` table is the same as the hook's; change both together. Exits 2 if a file could not be checked.
- `scripts/staging-guard.sh`: prints the staging URL if active tests may use it, or stops with exit 2.
- `scripts/lib/common.sh`: shared shell helpers. The production-domain rule, staging URL validation, and the `security-config.yaml` reader live here.
- `.github/workflows/repo-tests.yml`: runs this repo's tests and shellcheck. Not deployed to projects.
- `README.md`: the adoption guide.
- `.claude/settings.json`: for this repo, and the template that `deploy.py` adds to a project that wants the guard. Registers `.claude/hooks/pre-bash-guard.sh` as a `PreToolUse` hook on every Bash, Monitor, PowerShell, and MCP call.
- `.claude/hooks/pre-bash-guard.sh`: denies a `git commit` or `git push` that would add a blocked file name (`.env`, `.env.*`, `*.env`, `*.pem`, `*.key`, but not an `example`, `sample`, or `template` env file) or a secret pattern, and, when gitleaks is installed, one it reports. Also denies an active scanner aimed at a host `production_domains` blocks, using `prod_match` from `common.sh`, or at any URL host other than the `staging_url` host. Asks the user before a command listed in `DB_CHANGES`, destructive SQL in a client's arguments, or an MCP call that does the same, because it can change a live database. It parses only Bash syntax (the Bash and Monitor tools), so it denies any PowerShell command that mentions `git commit`, `git push`, or a scanner. It fails closed: unparseable input, missing config, or a target it cannot read is a deny, and any internal error exits 2.
- `.claude/agents/`: the Claude Code subagents. `security-lead` runs the scan and fans out to `database-auditor`, `cloud-auditor`, `appsec-scanner`, `auth-logic-auditor`, `widget-ai-auditor`, and `dast-staging`. No agent may write or edit files, or set a `model`: the user chooses it.
- `.claude/security-rules.md`: the rules every agent follows. The only copy; `CLAUDE.md` imports it.
- `.claude/skills/security-check/SKILL.md`: the `/security-check` command. It runs `security-lead`, and only when the user types it.
- `.claude/skills/security-fix/SKILL.md`: the `/security-fix` command. It runs in the user's own session, explains each fix, waits for a yes, writes fixes and tests, and never commits. Its own hook makes Claude Code ask before each file edit.
- `docs/security-prompt.md`: the same review and fix steps for other AI assistants.
- `docs/voice-attack-tests.md`: spoken attacks to read aloud to a voice assistant on staging.
- `tests/test-tools.sh`: tests for the scan, the staging guard, setup, and deploy. Run `bash tests/test-tools.sh`.
- `tests/test-agents.sh`: validates the agent files (frontmatter, no model, tools, description length, no secrets or placeholders). Needs PyYAML. Run `bash tests/test-agents.sh`.
- `tests/test-hooks.sh`: hermetic tests that pipe PreToolUse payloads into the Bash guard hook. Run `bash tests/test-hooks.sh`.
- `CLAUDE.md`: these standards.
