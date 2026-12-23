"""Built-in checks for /security-check: leaked secrets and open Firebase rules.

Python standard library and git only. Nothing is downloaded, no network is
used, and nothing from the project is executed.

  security_scan.py [--mode diff|full|history] [--base REF] [--root DIR] [--json]

  diff     files changed since REF (default HEAD), plus untracked files
  full     every file git does not ignore
  history  lines added by every commit on every branch and tag (secrets only)

Prints one line per finding and never prints a secret's value. Exit 0: nothing
at HIGH or above. 1: a HIGH or CRITICAL finding. 2: the scan could not run.
"""

import argparse
import json
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True  # leave no __pycache__ in the project
sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "lib"))
import firebase_check  # noqa: E402

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
MAX_FILE = 2 << 20
MAX_LINE = 20000
BLOCKED_NAME = re.compile(r"^(?:\.env(?:\..*)?|.*\.(?:pem|key))$", re.I)
ALLOWED_NAME = re.compile(r"^\.env\.(?:example|sample|template)$", re.I)

# The first eight also run in .claude/hooks/pre-bash-guard.sh; a test keeps them equal.
SECRETS = tuple((name, level, re.compile(pattern)) for name, level, pattern in (
    ("aws-access-key", "HIGH", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("private-key", "HIGH", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("github-token", "HIGH", r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    ("github-pat", "HIGH", r"\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("slack-token", "HIGH", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("sk-api-key", "HIGH", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("stripe-key", "HIGH", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    # Often a Firebase web key, which is public by design.
    ("google-api-key", "MEDIUM", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("database-url", "HIGH",
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://"
     r"[^\s:/@\"']*:[^\s@\"'$<{]+@(?!localhost\b|127\.0\.0\.1\b)"),
    ("assigned-secret", "MEDIUM",
     r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token)[\"']?\s*[:=]\s*"
     r"[\"'](?=[^\"']*[0-9])(?=[^\"']*[a-z])(?![^\"']*(?:example|\$\{|<))[^\"'\s]{12,}[\"']"),
))


class ScanError(Exception):
    pass


def git(root, *args):
    cmd = ["git", "-C", root, "-c", "core.fsmonitor=false", "-c", "core.quotepath=off"]
    try:
        done = subprocess.run(cmd + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=False)
    except OSError:
        raise ScanError("git is not installed or not on PATH")
    if done.returncode != 0:
        raise ScanError("git %s failed in %s" % (args[0], root))
    return done.stdout


def paths(raw):
    return {os.fsdecode(p) for p in raw.split(b"\0") if p}


def finding(rule, severity, path, line, message):
    return {"rule": rule, "severity": severity, "path": path, "line": line, "message": message}


def secrets_in(line):
    """Yield (rule, severity, value) for a line. Callers must not print value."""
    for name, level, regex in SECRETS:
        match = regex.search(line[:MAX_LINE])
        if match:
            yield name, level, match.group(0)


def scan_files(root, names):
    out, files, skipped = [], {}, []
    for name in sorted(names):
        full = os.path.join(root, name)
        # A submodule, a symlink, or a file deleted from the working tree.
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        base = os.path.basename(name)
        if BLOCKED_NAME.match(base) and not ALLOWED_NAME.match(base):
            out.append(finding("secret-file", "HIGH", name, 0,
                               "a key or env file that git does not ignore"))
        files[name.replace(os.sep, "/")] = full
        try:
            if os.path.getsize(full) > MAX_FILE:
                skipped.append(name + " (over 2 MB)")
                continue
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError:
            skipped.append(name + " (unreadable)")
            continue
        if b"\0" in data:
            continue
        for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
            for rule, level, _ in secrets_in(line):
                out.append(finding(rule, level, name, number, "possible secret (value not shown)"))
    try:
        out += firebase_check.check_files(files)
    except firebase_check.CheckError as exc:
        raise ScanError("Firebase check: %s" % exc)
    return out, skipped


def scan_history(root):
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ScanError("history needs a full clone; run git fetch --unshallow first")
    cmd = ["git", "-C", root, "-c", "core.quotepath=off", "log", "--all", "-p", "-U0", "--no-color",
           "--no-ext-diff", "--no-textconv", "--diff-merges=first-parent", "--format=commit %H"]
    out, seen = [], set()
    commit, path, in_hunk = "", "?", False
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.startswith("commit "):
                commit, in_hunk = line[7:19], False
            elif line.startswith("diff --git "):
                path, in_hunk = line.rsplit(" b/", 1)[-1], False
            elif line.startswith("@@"):
                in_hunk = True
            elif in_hunk and line.startswith("+"):
                for rule, level, value in secrets_in(line[1:]):
                    if (rule, path, value) not in seen:
                        seen.add((rule, path, value))
                        out.append(finding(rule, level, path, 0, "possible secret added in commit "
                                           + commit + " (value not shown)"))
    if proc.returncode != 0:
        raise ScanError("git log failed in %s" % root)
    return out


def scan(args):
    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        raise ScanError("not a directory: %s" % args.root)
    root = os.fsdecode(git(root, "rev-parse", "--show-toplevel")).rstrip("\r\n")
    if args.mode == "history":
        return scan_history(root), []
    untracked = paths(git(root, "ls-files", "--others", "--exclude-standard", "-z"))
    if args.mode == "full":
        return scan_files(root, paths(git(root, "ls-files", "-z")) | untracked)
    if args.base.startswith("-"):
        raise ScanError("--base is not a commit")
    try:
        base = os.fsdecode(git(root, "rev-parse", "--verify", "--quiet", args.base + "^{commit}"))
    except ScanError:
        raise ScanError("--base is not a commit: %s (a repo with no commits needs --mode full)"
                        % args.base)
    changed = git(root, "diff", "--name-only", "-z", "--no-ext-diff", "--diff-filter=ACMRT",
                  base.strip(), "--")
    return scan_files(root, paths(changed) | untracked)


def main(argv):
    parser = argparse.ArgumentParser(description="Look for leaked secrets and open Firebase rules.")
    parser.add_argument("--mode", choices=("diff", "full", "history"), default="diff")
    parser.add_argument("--base", default="HEAD", help="diff mode: compare with this commit")
    parser.add_argument("--root", default=".", help="project directory (default: current)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        findings, skipped = scan(args)
    except (OSError, ScanError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 2
    findings.sort(key=lambda f: (LEVELS.index(f["severity"]), f["path"], f["line"]))
    if args.json:
        print(json.dumps({"mode": args.mode, "findings": findings, "skipped": skipped}, indent=2))
    else:
        for item in findings:
            print("%(severity)-8s %(rule)s  %(path)s:%(line)s  %(message)s" % item)
        for name in skipped:
            print("skipped  %s" % name)
        print("%s scan: %d finding(s)" % (args.mode, len(findings)))
    return int(any(f["severity"] in LEVELS[:2] for f in findings))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
