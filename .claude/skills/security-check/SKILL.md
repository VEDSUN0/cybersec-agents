---
name: security-check
description: Security review of the code being worked on. Use before a commit, a pull request, or a release, or when the user asks whether a change is safe. Reports ranked findings with fixes and changes nothing.
argument-hint: "[full | database | cloud | voice | staging | base REF]"
context: fork
agent: security-lead
allowed-tools: Bash(python3 scripts/security_scan.py *), Bash(python scripts/security_scan.py *)
---

Run a security review of this repository. What the user asked for: "$ARGUMENTS"

- Empty: a diff review of changed and untracked files.
- `base REF`: a diff review of everything since that branch or commit.
- `full`: a first audit of the whole repo, database first, with git history.
- `database`: only `database-auditor` and the data access sections (2 and 5) of
  `auth-logic-auditor`, over the whole repo.
- `cloud`: only `cloud-auditor`, over the whole repo.
- `voice`: only `widget-ai-auditor`, over the whole repo.
- `staging`: the user is asking for active tests of `project.staging_url`.
  Start `dast-staging` only.
- Anything else: a file or feature to review in full, old code included.

Write for a developer who is not a security specialist. Begin with one line:
no blocking problems found, or fix these first. Then give the report. End by
saying that `/security-fix` can write the fixes.
