#!/usr/bin/env bash
# Validates the subagent definitions in .claude/agents/. No network.
# Each file needs YAML frontmatter with name, description, and tools, no model
# (the user chooses it), a name equal to its file name, the tools this repo assigns it, a
# description under 250 characters, a prompt body, and no secrets or
# placeholders. Negative cases copy the real agents, break one thing, and
# check that the validator rejects it.
set -euo pipefail
export LC_ALL=C

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly REPO
readonly AGENTS_DIR="$REPO/.claude/agents"

SUITE_TMP="$(mktemp -d)"
readonly SUITE_TMP
trap 'rm -rf -- "$SUITE_TMP"' EXIT

passed=0
failed=0
T=""
PY=""
RC=0

# Probe, not just look up: on Windows "python3" can be a Store stub.
for cand in python3 python; do
  if command -v "$cand" > /dev/null 2>&1 && "$cand" -I -c 'import yaml' > /dev/null 2>&1; then
    PY="$cand"
    break
  fi
done
if [[ -z "$PY" ]]; then
  printf 'error: no python3 or python with PyYAML on PATH (pip install pyyaml)\n' >&2
  exit 1
fi
readonly PY

readonly VALIDATOR="$SUITE_TMP/validate_agents.py"
cat > "$VALIDATOR" <<'EOF'
"""validate_agents.py DIR: check every agent file in DIR. Exit 0 ok, 1 invalid, 2 usage."""

import os
import re
import sys

import yaml

# name -> tools. Least privilege: no agent may write or edit files.
EXPECTED = {
    "security-lead": ["Agent", "Read", "Grep", "Glob", "Bash"],
    "database-auditor": ["Read", "Grep", "Glob"],
    "cloud-auditor": ["Read", "Grep", "Glob"],
    "appsec-scanner": ["Read", "Grep", "Glob", "Bash"],
    "auth-logic-auditor": ["Read", "Grep", "Glob"],
    "widget-ai-auditor": ["Read", "Grep", "Glob"],
    "dast-staging": ["Read", "Bash"],
}
REQUIRED = ("name", "description", "tools")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
MAX_DESCRIPTION = 250

# Only the rule name is printed on a hit, never the matched text.
SECRET_RULES = (
    ("aws-access-key", r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    ("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("sk-api-key", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("stripe-key", r"\b[sr]k_(live|test)_[A-Za-z0-9]{16,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."),
    ("assigned-secret",
     r"(?i)\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"),
)
PLACEHOLDER_RULES = (
    ("marker", r"\b(TODO|FIXME|TBD|XXX|CHANGEME|CHANGE_ME|REPLACE_ME)\b"),
    ("your-value", r"\bYOUR_[A-Z0-9_]+\b"),
    ("lorem-ipsum", r"(?i)\blorem ipsum\b"),
    ("template-variable", r"\{\{\s*[A-Za-z_][\w.]*\s*\}\}"),
)


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects a repeated key, which plain safe_load keeps silently."""


def construct_unique_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, "duplicate key: %s" % (key,), key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_unique_mapping)


def split_frontmatter(text):
    lines = text.split("\n")
    if not lines or lines[0] != "---":
        raise ValueError("file must start with a --- frontmatter line")
    for i in range(1, len(lines)):
        if lines[i] == "---":
            return "\n".join(lines[1:i]), "\n".join(lines[i + 1:])
    raise ValueError("frontmatter has no closing --- line")


def check_agent(path):
    stem = os.path.basename(path)[: -len(".md")]
    with open(path, "rb") as handle:
        text = handle.read().decode("utf-8").replace("\r\n", "\n")
    head, body = split_frontmatter(text)
    try:
        meta = yaml.load(head, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise ValueError("invalid YAML frontmatter: %s" % (str(exc).splitlines()[0],))
    if not isinstance(meta, dict):
        raise ValueError("frontmatter is not a mapping")
    for key in REQUIRED:
        if key not in meta:
            raise ValueError("missing field: %s" % (key,))
        if not isinstance(meta[key], str) or not meta[key].strip():
            raise ValueError("field %s must be a non-empty string" % (key,))
    name = meta["name"]
    if not NAME_RE.match(name):
        raise ValueError("name must match %s" % (NAME_RE.pattern,))
    if name != stem:
        raise ValueError("name %s does not match file name %s.md" % (name, stem))
    if name not in EXPECTED:
        raise ValueError("unexpected agent: %s" % (name,))
    tools = EXPECTED[name]
    if "model" in meta:
        raise ValueError("model is set, but the user chooses the model")
    description = meta["description"]
    if len(description) >= MAX_DESCRIPTION:
        raise ValueError("description is %d characters, must be under %d"
                         % (len(description), MAX_DESCRIPTION))
    if "\n" in description:
        raise ValueError("description must be one line")
    # Claude starts an agent on its own when the description invites it to.
    if "Use only when" not in description or "proactively" in description.lower():
        raise ValueError("description must say to use the agent only when the user asks")
    got_tools = [tool.strip() for tool in meta["tools"].split(",")]
    if any(not tool for tool in got_tools) or len(set(got_tools)) != len(got_tools):
        raise ValueError("tools must be a comma-separated list with no empty or repeated entry")
    if sorted(got_tools) != sorted(tools):
        raise ValueError("tools are %s, want %s" % (", ".join(got_tools), ", ".join(tools)))
    if not body.strip():
        raise ValueError("prompt body is empty")
    for rule, pattern in SECRET_RULES:
        if re.search(pattern, text):
            raise ValueError("possible secret (%s)" % (rule,))
    for rule, pattern in PLACEHOLDER_RULES:
        if re.search(pattern, text):
            raise ValueError("placeholder text (%s)" % (rule,))
    return name


def main(argv):
    if len(argv) != 1 or not os.path.isdir(argv[0]):
        print("error: usage: validate_agents.py DIR", file=sys.stderr)
        return 2
    files = sorted(f for f in os.listdir(argv[0]) if f.endswith(".md"))
    errors = []
    for missing in sorted(set(EXPECTED) - {f[: -len(".md")] for f in files}):
        errors.append("%s.md: missing agent" % (missing,))
    for name in files:
        try:
            check_agent(os.path.join(argv[0], name))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            errors.append("%s: %s" % (name, exc))
    for error in errors:
        print("error: %s" % (error,), file=sys.stderr)
    if errors:
        return 1
    print("ok: %d agents" % (len(files),))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
EOF

# --- helpers (run inside a test's subshell) ---------------------------------

fail() { printf 'assertion failed: %s\n' "$1" >&2; exit 1; }

# validate DIR: RC gets the exit code; output goes to $T/out and $T/err.
validate() {
  RC=0
  "$PY" -I "$VALIDATOR" "$1" > "$T/out" 2> "$T/err" || RC=$?
}

# expect_rejected DIR MESSAGE: the validator exits 1 and names the problem.
expect_rejected() {
  validate "$1"
  [[ "$RC" == 1 ]] || fail "exit code $RC, want 1; stderr: $(< "$T/err")"
  grep -qF -- "$2" "$T/err" || fail "stderr lacks '$2': $(< "$T/err")"
}

# copy_agents: copy the real agents into $T/agents with LF line endings, so
# the sed edits below match on a Windows checkout too.
copy_agents() {
  local file
  mkdir -- "$T/agents"
  for file in "$AGENTS_DIR"/*.md; do
    sed -e 's/\r$//' -- "$file" > "$T/agents/${file##*/}"
  done
}

# rewrite FILE SED_SCRIPT: apply SED_SCRIPT to FILE via a temp file.
rewrite() {
  sed -e "$2" -- "$1" > "$1.tmp"
  mv -- "$1.tmp" "$1"
}

run_test() {
  local name="$1" rc
  shift
  T="$(mktemp -d "$SUITE_TMP/t.XXXXXX")"
  set +e
  (
    set -euo pipefail
    cd -- "$T"
    "$@"
  ) > "$T/test.log" 2>&1
  rc=$?
  set -e
  if (( rc == 0 )); then
    passed=$((passed + 1))
    printf 'PASS %s\n' "$name"
  else
    failed=$((failed + 1))
    printf 'FAIL %s\n' "$name"
    sed 's/^/    /' "$T/test.log" | tail -n 15
  fi
  rm -rf -- "$T"
}

# --- tests ------------------------------------------------------------------

repo_agents_valid() {
  local count
  validate "$AGENTS_DIR"
  [[ "$RC" == 0 ]] || fail "exit code $RC; stderr: $(< "$T/err")"
  count="$(find "$AGENTS_DIR" -maxdepth 1 -name '*.md' | wc -l)"
  [[ "$count" -eq 7 ]] || fail "found $count agent files, want 7"
  grep -qx 'ok: 7 agents' "$T/out" || fail "unexpected output: $(< "$T/out")"
}

crlf_agents_valid() {
  local file
  copy_agents
  for file in "$T"/agents/*.md; do rewrite "$file" 's/$/\r/'; done
  validate "$T/agents"
  [[ "$RC" == 0 ]] || fail "exit code $RC; stderr: $(< "$T/err")"
}

# mutated FILE SED_SCRIPT MESSAGE: break one copied agent and expect MESSAGE.
mutated() {
  copy_agents
  rewrite "$T/agents/$1" "$2"
  expect_rejected "$T/agents" "$3"
}

long_description() {
  local pad
  pad="$(printf '%0250d' 0)"
  mutated appsec-scanner.md "s/^description: .*/description: Use only when $pad/" \
    "appsec-scanner.md: description is 264 characters, must be under 250"
}

secret_in_body() {
  local key
  key="AKIA$(printf 'Q%.0s' {1..16})"
  mutated dast-staging.md "\$a\\
key $key" "dast-staging.md: possible secret (aws-access-key)"
  ! grep -qF -- "$key" "$T/err" || fail "validator printed the secret"
}

missing_agent() {
  copy_agents
  rm -- "$T/agents/widget-ai-auditor.md"
  expect_rejected "$T/agents" "widget-ai-auditor.md: missing agent"
}

extra_agent() {
  copy_agents
  sed -e 's/^name: dast-staging$/name: dast-prod/' -- "$T/agents/dast-staging.md" > "$T/agents/dast-prod.md"
  expect_rejected "$T/agents" "dast-prod.md: unexpected agent: dast-prod"
}

# Every agent must point at the rules file that deploy.sh ships, and the
# /security-check skill must run an agent that exists.
rules_and_skill_wired() {
  local file skill="$REPO/.claude/skills/security-check/SKILL.md"
  [[ -s "$REPO/.claude/security-rules.md" ]] || fail "no security-rules.md"
  grep -qxF '@.claude/security-rules.md' "$REPO/CLAUDE.md" || fail "CLAUDE.md does not import the rules"
  for file in "$AGENTS_DIR"/*.md; do
    grep -qF '.claude/security-rules.md' "$file" || fail "$file does not name the rules file"
  done
  grep -qx 'agent: security-lead' "$skill" || fail "the skill does not run security-lead"
  grep -qx 'context: fork' "$skill" || fail "the skill does not run in a subagent"
}

# Nothing starts by itself, and /security-fix cannot edit a file without a prompt.
skills_ask_first() {
  "$PY" -I -c '
import json, subprocess, sys, yaml
for path in sys.argv[1:]:
    head = open(path, encoding="utf-8").read().split("\n---\n")[0][4:]
    meta = yaml.safe_load(head)
    assert meta.get("disable-model-invocation") is True, path + ": Claude can start it"
entries = meta["hooks"]["PreToolUse"]
for tool in ("Edit", "Write", "NotebookEdit"):
    hooks = [h for e in entries if tool in e["matcher"].split("|") for h in e["hooks"]]
    assert hooks and not any(h.get("once") for h in hooks), "no prompt before " + tool
    out = json.loads(subprocess.run(["bash", "-c", hooks[0]["command"]], check=True, capture_output=True).stdout)
    assert out["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
' "$REPO/.claude/skills/security-check/SKILL.md" "$REPO/.claude/skills/security-fix/SKILL.md"
}

# An entry that names only a rule would hide that rule in every file.
known_safe_needs_rule_and_file() {
  "$PY" -I -c '
import re, sys, yaml
fields = {"id", "rule", "file", "reason", "approved_by", "expires_on"}
example, rules = (open(p, encoding="utf-8").read() for p in sys.argv[1:])
for entry in yaml.safe_load(example)["entries"]:
    assert set(entry) == fields, entry
line = next(l for l in rules.splitlines() if "needs all" in l)
assert set(re.findall("\x60([a-z_]+)\x60", line)) == fields, line
' "$REPO/known-safe.example.yaml" "$REPO/.claude/security-rules.md"
}

usage_error() {
  validate "$T/no-such-dir"
  [[ "$RC" == 2 ]] || fail "exit code $RC, want 2"
}

run_test "skills run only when typed, and /security-fix asks before each edit" skills_ask_first
run_test "a known-safe entry names both a rule and a file" known_safe_needs_rule_and_file
run_test "the seven repo agents are valid" repo_agents_valid
run_test "agents checked out with CRLF line endings are valid" crlf_agents_valid
run_test "rejects a file without frontmatter" mutated security-lead.md '1d' \
  "security-lead.md: file must start with a --- frontmatter line"
run_test "rejects frontmatter with no closing line" mutated security-lead.md '5d' \
  "security-lead.md: frontmatter has no closing --- line"
run_test "rejects invalid YAML" mutated security-lead.md 's/^tools: .*/tools: [Read/' \
  "security-lead.md: invalid YAML frontmatter"
run_test "rejects a duplicate key" mutated auth-logic-auditor.md '/^tools: /a\
tools: Read, Grep, Glob, Bash' "auth-logic-auditor.md: invalid YAML frontmatter: duplicate key: tools"
run_test "rejects a missing tools field" mutated appsec-scanner.md '/^tools: /d' \
  "appsec-scanner.md: missing field: tools"
run_test "rejects an empty description" mutated appsec-scanner.md 's/^description: .*/description: ""/' \
  "appsec-scanner.md: field description must be a non-empty string"
run_test "rejects a name that does not match the file name" mutated dast-staging.md \
  's/^name: dast-staging$/name: dast-live/' "name dast-live does not match file name dast-staging.md"
run_test "rejects an agent that sets its own model" mutated widget-ai-auditor.md '/^tools: /a\
model: opus' "widget-ai-auditor.md: model is set, but the user chooses the model"
run_test "rejects a description over 250 characters" long_description
run_test "rejects a description that lets Claude start the agent" mutated dast-staging.md \
  's/^description: .*/description: Use proactively for staging scans./' "only when the user asks"
run_test "rejects a tool the agent may not have" mutated auth-logic-auditor.md \
  's/^tools: .*/tools: Read, Grep, Glob, Write/' "auth-logic-auditor.md: tools are Read, Grep, Glob, Write"
run_test "rejects a repeated tool" mutated dast-staging.md 's/^tools: .*/tools: Read, Bash, Bash/' \
  "dast-staging.md: tools must be a comma-separated list"
run_test "rejects an empty prompt body" mutated appsec-scanner.md "6,\$d" \
  "appsec-scanner.md: prompt body is empty"
run_test "rejects a secret without printing it" secret_in_body
run_test "rejects placeholder text" mutated security-lead.md "\$a\\
Fill in later: CHANGE_ME" "security-lead.md: placeholder text (marker)"
run_test "rejects a missing agent" missing_agent
run_test "rejects an agent the repo does not define" extra_agent
run_test "every agent names the shared rules and the skill runs security-lead" rules_and_skill_wired
run_test "exits 2 on a missing directory" usage_error

printf '\n%d passed, %d failed\n' "$passed" "$failed"
(( failed == 0 ))
