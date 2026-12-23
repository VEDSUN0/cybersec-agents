"""Copy the security team into a project, for scripts/deploy.sh.

Standard library only. Run with python -I.

  deploy.py SOURCE TARGET [--dry-run] [--guard-on | --guard-off]

Plans every write first. If one file is in the way, nothing is written. A
manifest records the SHA-256 of each deployed file, so a later run replaces
only files nobody edited. The guard hook is registered only when asked for; with
neither option, an update leaves it as it is.
"""

import hashlib
import json
import os
import re
import sys
import tempfile

# "HASH  PATH" lines, as sha256sum prints them. As JSON, secret scanners take
# "...auth...": "<hash>" for a leaked key, which can block every commit.
MANIFEST = ".claude/security-team.sha256"
SETTINGS = ".claude/settings.json"
HOOK = "pre-bash-guard.sh"
OLD_MATCHERS = ("Bash|PowerShell", "Bash|Monitor|PowerShell")  # what earlier versions put in SETTINGS
FILES = (
    ".claude/agents/appsec-scanner.md",
    ".claude/agents/auth-logic-auditor.md",
    ".claude/agents/cloud-auditor.md",
    ".claude/agents/dast-staging.md",
    ".claude/agents/database-auditor.md",
    ".claude/agents/security-lead.md",
    ".claude/agents/widget-ai-auditor.md",
    ".claude/hooks/" + HOOK,
    ".claude/security-rules.md",
    ".claude/skills/security-check/SKILL.md",
    ".claude/skills/security-fix/SKILL.md",
    "docs/security-prompt.md",
    "docs/voice-attack-tests.md",
    "known-safe.example.yaml",
    "scripts/lib/common.sh",
    "scripts/lib/firebase_check.py",
    "scripts/security_scan.py",
    "scripts/setup.sh",
    "scripts/staging-guard.sh",
    "security-config.example.yaml",
)
APPEND = {
    ".gitignore": (".env", ".env.*", "!.env.example", "security-config.yaml"),
    ".gitattributes": ("*.sh text eol=lf",),
}
MANIFEST_RE = re.compile(r"([0-9a-f]{64})  (\S+)")


class DeployError(Exception):
    pass


def digest(data):
    # Line endings do not count as an edit: git may check files out with CRLF.
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def read(root, rel):
    """The file's bytes, or None if there is no such file."""
    path = root
    for part in rel.split("/"):
        path = os.path.join(path, part)
        if os.path.islink(path):
            raise DeployError("%s is reached through a symlink" % rel)
    if not os.path.lexists(path):
        return None
    if not os.path.isfile(path):
        raise DeployError("%s is not a regular file" % rel)
    with open(path, "rb") as handle:
        return handle.read()


def load_json(data, rel):
    try:
        value = json.loads(data.decode("utf-8-sig"))
    except ValueError:
        raise DeployError("%s is not valid JSON; fix it first" % rel)
    if not isinstance(value, dict):
        raise DeployError("%s is not a JSON object" % rel)
    return value


def load_manifest(data):
    out = {}
    for line in (data or b"").decode("utf-8").splitlines():
        match = MANIFEST_RE.fullmatch(line)
        if not match:
            raise DeployError("%s has a line that is not HASH  PATH" % MANIFEST)
        out[match.group(2)] = match.group(1)
    return out


def merged_settings(ours, theirs):
    """theirs with our hook entry added or updated, or None if it is already there."""
    mine = load_json(ours, SETTINGS)["hooks"]["PreToolUse"]
    data = load_json(theirs, SETTINGS)
    hooks = data.setdefault("hooks", {})
    entries = hooks.setdefault("PreToolUse", []) if isinstance(hooks, dict) else None
    if not isinstance(entries, list):
        raise DeployError("%s has an unexpected hooks section" % SETTINGS)
    if any(entry in entries for entry in mine):
        return None
    old = [entry for entry in entries for want in mine for matcher in OLD_MATCHERS
           if entry == dict(want, matcher=matcher)]
    if old:
        old[0]["matcher"] = mine[0]["matcher"]
    elif HOOK in json.dumps(entries):
        raise DeployError("%s already runs %s with other settings; remove that entry first"
                          % (SETTINGS, HOOK))
    else:
        entries.extend(mine)
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def without_hook(ours, theirs):
    """theirs with our hook entry removed, and nothing else changed."""
    mine = load_json(ours, SETTINGS)["hooks"]["PreToolUse"]
    data = load_json(theirs, SETTINGS)
    drop = [dict(want, matcher=matcher) for want in mine for matcher in (want["matcher"],) + OLD_MATCHERS]
    kept = [entry for entry in data["hooks"]["PreToolUse"] if entry not in drop]
    if HOOK in json.dumps(kept):
        raise DeployError("%s runs %s with other settings; remove that entry yourself" % (SETTINGS, HOOK))
    data["hooks"]["PreToolUse"] = kept
    if not kept:
        del data["hooks"]["PreToolUse"]
    if not data["hooks"]:
        del data["hooks"]
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def wanted_settings(ours, theirs, guard):
    """New settings.json bytes, or None to leave it. guard: True, False, or None to keep."""
    hooks = load_json(theirs, SETTINGS).get("hooks") if theirs is not None else None
    installed = isinstance(hooks, dict) and HOOK in json.dumps(hooks.get("PreToolUse"))
    if guard or (guard is None and installed):
        return ours if theirs is None else merged_settings(ours, theirs)
    return without_hook(ours, theirs) if installed else None


def appended(theirs, lines):
    text = (theirs or b"").decode("utf-8")
    have = {line.strip() for line in text.splitlines()}
    missing = [line for line in lines if line not in have]
    if not missing:
        return None
    # The last match wins in .gitignore, so an exception must follow the lines added here.
    missing = [line for line in lines if line in missing or line.startswith("!")]
    if text and not text.endswith("\n"):
        text += "\n"
    return (text + "\n".join(missing) + "\n").encode("utf-8")


def plan(source, target, guard):
    """Return [(rel, bytes)] to write, or raise DeployError naming every problem."""
    old_raw = read(target, MANIFEST)
    old = load_manifest(old_raw)
    writes, conflicts, manifest = [], [], {}
    for rel in FILES:
        new = read(source, rel)
        if new is None:
            raise DeployError("%s is missing from the source" % rel)
        manifest[rel] = digest(new)
        have = read(target, rel)
        if have is not None and digest(have) == manifest[rel]:
            continue
        if have is not None and digest(have) != old.get(rel):
            conflicts.append(rel)
            continue
        writes.append((rel, new))
    if conflicts:
        raise DeployError("these files exist and are yours or were edited; move or rename them:\n  "
                          + "\n  ".join(conflicts))
    new = wanted_settings(read(source, SETTINGS), read(target, SETTINGS), guard)
    if new is not None:
        writes.append((SETTINGS, new))
    for rel, lines in APPEND.items():
        new = appended(read(target, rel), lines)
        if new is not None:
            writes.append((rel, new))
    new = "".join("%s  %s\n" % (manifest[rel], rel) for rel in FILES).encode("ascii")
    if new != (old_raw or b"").replace(b"\r\n", b"\n"):
        writes.append((MANIFEST, new))
    return writes


def write(target, rel, data):
    path = os.path.join(target, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644
    if rel.endswith(".sh"):
        mode |= 0o111
    fd, tmp = tempfile.mkstemp(prefix=".deploy.", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def main(argv):
    flags = argv[2:]
    if len(argv) < 2 or set(flags) - {"--dry-run", "--guard-on", "--guard-off"}:
        print("usage: see the docstring of deploy.py", file=sys.stderr)
        return 2
    source, target = argv[:2]
    dry = "--dry-run" in flags
    guard = True if "--guard-on" in flags else False if "--guard-off" in flags else None
    try:
        writes = plan(source, target, guard)
        for rel, data in writes:
            if not dry:
                write(target, rel, data)
            print("%s %s" % ("would write" if dry else "wrote", rel))
    except (OSError, KeyError, UnicodeDecodeError, DeployError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 1
    if not writes:
        print("already up to date")
    elif not dry:
        print("\nDone. Restart Claude Code in %s, then type /security-check" % target)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
