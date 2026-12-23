"""Built-in checks for /security-check: leaked secrets and open Firebase rules.

Python standard library and git only. Nothing is downloaded, no network is
used, and nothing from the project is executed.

  security_scan.py [--mode diff|full|history] [--base REF] [--root DIR] [--json]

  diff     files changed since REF (default HEAD), plus untracked files
  full     every file git does not ignore
  history  lines added by every commit on every branch and tag (secrets only)

Prints one line per finding and never prints a secret's value. Exit 0: nothing
at HIGH or above. 1: a HIGH or CRITICAL finding. 2: the scan could not run, or
could not read a Firebase file, so what it printed is incomplete.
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
# A long line is searched in overlapping pieces, to bound the time a regex takes.
PIECE, OVERLAP = 20000, 1000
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
    ("supabase-secret-key", "HIGH", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    # A JWT whose payload holds "service_role", in each of its three base64 alignments.
    # The lookahead skips the published key of a local Supabase (issuer supabase-demo).
    ("supabase-service-key", "HIGH",
     r"\beyJ[\w-]{10,200}\.(?!eyJpc3MiOiJzdXBhYmFzZS1kZW1v)[\w-]{0,1000}"
     r"(?:c2VydmljZV9yb2xl|NlcnZpY2Vfcm9sZ|zZXJ2aWNlX3JvbG)[\w-]{0,1000}\."),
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
        for start in range(0, max(len(line) - OVERLAP, 1), PIECE - OVERLAP):
            match = regex.search(line[start:start + PIECE])
            if match:
                yield name, level, match.group(0)
                break


def decode(data):
    """A file's text, or None if it is binary. PowerShell writes UTF-16 with a BOM."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return None if b"\0" in data else data.decode("utf-8", "replace")


def printable(text):
    """Escape control characters, so a file name cannot forge a line of output."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: "\\x%02x" % ord(m.group(0)), text)


def scan_files(root, names, project):
    """Scan names. project: every file in the project, to find each firebase.json."""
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
        text = decode(data)
        if text is None:
            continue
        for number, line in enumerate(text.split("\n"), 1):
            for rule, level, _ in secrets_in(line):
                out.append(finding(rule, level, name, number, "possible secret (value not shown)"))
    configs = {name.replace(os.sep, "/"): os.path.join(root, name) for name in project
               if os.path.basename(name) == "firebase.json" and os.path.isfile(os.path.join(root, name))
               and not os.path.islink(os.path.join(root, name))}
    rules, errors = firebase_check.check_files(root, files, configs)
    return out + rules, skipped, errors


def scan_history(root):
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ScanError("history needs a full clone; run git fetch --unshallow first")
    cmd = ["git", "-C", root, "-c", "core.quotepath=off", "log", "--all", "-p", "-U0", "--no-color",
           "--no-ext-diff", "--no-textconv", "--text", "--diff-merges=first-parent", "--format=commit %H"]
    out, seen = [], set()
    commit, path, in_hunk = "", "?", False
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for raw in proc.stdout:
            if b"\0" in raw:
                continue  # binary: --text is there for text that .gitattributes hides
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
        return scan_history(root), [], []
    untracked = paths(git(root, "ls-files", "--others", "--exclude-standard", "-z"))
    project = paths(git(root, "ls-files", "-z")) | untracked
    if args.mode == "full":
        return scan_files(root, project, project)
    if args.base.startswith("-"):
        raise ScanError("--base is not a commit")
    try:
        base = os.fsdecode(git(root, "rev-parse", "--verify", "--quiet", args.base + "^{commit}"))
    except ScanError:
        raise ScanError("--base is not a commit: %s (a repo with no commits needs --mode full)"
                        % args.base)
    changed = git(root, "diff", "--name-only", "-z", "--no-ext-diff", "--diff-filter=ACMRT",
                  base.strip(), "--")
    return scan_files(root, paths(changed) | untracked, project)


def main(argv):
    parser = argparse.ArgumentParser(description="Look for leaked secrets and open Firebase rules.")
    parser.add_argument("--mode", choices=("diff", "full", "history"), default="diff")
    parser.add_argument("--base", default="HEAD", help="diff mode: compare with this commit")
    parser.add_argument("--root", default=".", help="project directory (default: current)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        findings, skipped, errors = scan(args)
    except (OSError, ScanError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 2
    findings.sort(key=lambda f: (LEVELS.index(f["severity"]), f["path"], f["line"]))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # a file name may not be valid text
    if args.json:
        print(json.dumps({"mode": args.mode, "findings": findings, "skipped": skipped,
                          "errors": errors}, indent=2))
    else:
        for item in findings:
            print(printable("%(severity)-8s %(rule)s  %(path)s:%(line)s  %(message)s" % item))
        for name in skipped:
            print(printable("skipped  %s" % name))
        print("%s scan: %d finding(s)" % (args.mode, len(findings)))
    for message in errors:
        print(printable("error: Firebase check: %s" % message), file=sys.stderr)
    if errors:
        return 2
    return int(any(f["severity"] in LEVELS[:2] for f in findings))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
