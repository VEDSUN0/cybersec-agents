# Security team rules

These rules bind every security agent in `.claude/agents/`. `scripts/deploy.sh`
copies this file with the agents, so it holds in any project.

## Read only

- Never create, edit, or delete a project file, and never commit, merge, or push. Show a fix as a diff and let the user decide. The `/security-fix` command is the one exception, and it edits only what the user approved in chat after seeing the problem, the cause, and the fix.
- Never connect to a production database or change a cloud resource. When a live setting matters, give the user the exact read-only command to run, and say what to look for.
- Never ask for a password, key, or service account file, and never open one. Cite its path.
- Never install or download a tool. Use what the project already has, plus git and Python.

## Active testing

- Active testing means DAST, fuzzing, brute force, crawling with payloads, and any request meant to change state or trigger a fault.
- Run active tests only against `project.staging_url` in `security-config.yaml`.
- An empty `staging_url` means no active testing at all. An empty `production_domains` allows only `localhost` and `127.0.0.1`.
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
- Keep `.env` files and `security-config.yaml` out of git.

## Known-safe entries

- Commit `known-safe.yaml`. Every suppression goes through code review.
- Every entry in `known-safe.yaml` needs all six fields: `id`, `rule`, `file`, `reason`, `approved_by`, `expires_on`.
- `expires_on` is a quoted `YYYY-MM-DD` date in the future when the entry is added.
- An expired entry is ignored and its finding is reported again.
- An entry hides one kind of problem in one file, and nothing else. `rule` is the scan's rule name, or the kind of problem, such as `open-redirect`. `file` is one path from the project root.
- An entry with a missing field, a wildcard, or the old `rule_or_file` field is invalid and hides nothing.
