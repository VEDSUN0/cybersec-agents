---
name: security-check
description: Security review of the code being worked on, or of the feature just pushed. Runs only when the user types it. Reports ranked findings with fixes and changes nothing.
argument-hint: "[pushed | full | database | cloud | voice | staging | base REF]"
disable-model-invocation: true
context: fork
agent: security-lead
allowed-tools: Bash(python3 scripts/security_scan.py *), Bash(python scripts/security_scan.py *)
---

Run a security review of this repository. What the user asked for: "$ARGUMENTS"

- Empty: a diff review of changed and untracked files.
- `pushed`, or words such as "the feature I just pushed": a diff review of that
  feature, using the scan's `--pushed` option.
- `base REF`: a diff review of everything since that branch or commit.
- `full`: a first audit of the whole repo, database first, with git history.
- `database`: only `database-auditor` and the data access sections (2 and 5) of
  `auth-logic-auditor`, over the whole repo.
- `cloud`: only `cloud-auditor`, over the whole repo.
- `voice`: only `widget-ai-auditor`, over the whole repo.
- `staging`: the user is asking for active tests of `project.staging_url`.
  Start `dast-staging` only.
- Anything else: a file or feature to review in full, old code included.

Write for someone who is not a security specialist, and explain any term they
may not know. Begin with one line:
no blocking problems found, or fix these first. Then give the report. End by
saying that `/security-fix` can write the fixes, and that it asks before it
changes anything.
