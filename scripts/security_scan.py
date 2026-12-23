"""Built-in checks for /security-check: leaked secrets and open Firebase rules.

Python standard library and git only. Nothing is downloaded, no network is
used, and nothing from the project is executed.

  security_scan.py [--mode diff|full|history] [--base REF | --pushed] [--root DIR] [--json]

  diff     files changed since REF (default HEAD), plus untracked files. --pushed
           finds REF: where the feature that was just pushed began
  full     every file git does not ignore
  history  lines added by every commit on every branch and tag (secrets only)

Prints one line per finding and never prints a secret's value. Exit 0: nothing
at HIGH or above. 1: a HIGH or CRITICAL finding. 2: the scan could not run, or
could not check a file, so what it printed is incomplete.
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
MAX_FILE = 50 << 20
# A long line is searched in overlapping pieces, to bound the time a regex takes.
PIECE, OVERLAP = 20000, 1000
BLOCKED_NAME = re.compile(r"^(?:\.env\..*|.*\.(?:env|pem|key))$", re.I)
ALLOWED_NAME = re.compile(r"^(?:\.env\.(?:example|sample|template)|(?:example|sample|template)\.env)$", re.I)

# .claude/hooks/pre-bash-guard.sh has the same table; a test keeps them equal. A rule
# runs only on a line that holds one of its hints, which keeps large files fast.
SECRETS = tuple((name, hints, re.compile(pattern)) for name, hints, pattern in (
    ("aws-access-key", ("AKIA", "ASIA"), r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("private-key", ("PRIVATE KEY-----",), r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("github-token", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    ("github-pat", ("github_pat_",), r"\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("gitlab-token", ("glpat-",), r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("npm-token", ("npm_",), r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("slack-token", ("xox",), r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("slack-webhook", ("hooks.slack.com",), r"hooks\.slack\.com/services/T\w+/B\w+/\w{20,}"),
    ("sk-api-key", ("sk-",), r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("elevenlabs-key", ("sk_",), r"\bsk_[0-9a-f]{40,}\b"),
    ("groq-key", ("gsk_",), r"\bgsk_[A-Za-z0-9]{40,}"),
    ("huggingface-token", ("hf_",), r"\bhf_[A-Za-z0-9]{30,}"),
    ("replicate-token", ("r8_",), r"\br8_[A-Za-z0-9]{30,}"),
    ("xai-key", ("xai-",), r"\bxai-[A-Za-z0-9]{40,}"),
    ("stripe-key", ("k_live_", "k_test_"), r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("stripe-webhook-secret", ("whsec_",), r"\bwhsec_[A-Za-z0-9+/]{24,}"),
    ("sendgrid-key", ("SG.",), r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}"),
    # The token itself has no prefix, so the name next to it has to say what it is.
    ("twilio-auth-token", ("twilio", "Twilio", "TWILIO"),
     r"(?i)twilio[a-z_]{0,40}(?:token|secret)[\"\x27]?\s*[:=]\s*[\"\x27]?[0-9a-z]{32}\b"),
    ("google-oauth-secret", ("GOCSPX-",), r"\bGOCSPX-[A-Za-z0-9_-]{20,}"),
    # Often a Firebase web key, which is public by design.
    ("google-api-key", ("AIza",), r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("database-url", ("://",),
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://"
     r"[^\s:/@\"\x27]{0,200}:[^\s@\"\x27$<{]{1,200}@(?!localhost\b|127\.0\.0\.1\b)"),
    ("supabase-access-token", ("sbp_",), r"\bsbp_[0-9a-f]{40}\b"),
    ("supabase-secret-key", ("sb_secret_",), r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    # A JWT whose payload holds "service_role", in each of its three base64 alignments.
    # The lookahead skips the published key of a local Supabase (issuer supabase-demo).
    ("supabase-service-key", ("eyJ",),
     r"\beyJ[\w-]{10,200}\.(?!eyJpc3MiOiJzdXBhYmFzZS1kZW1v)[\w-]{0,1000}"
     r"(?:c2VydmljZV9yb2xl|NlcnZpY2Vfcm9sZ|zZXJ2aWNlX3JvbG)[\w-]{0,1000}\."),
))
HINTS = tuple(hint for _, hints, _ in SECRETS for hint in hints)
# Values with no known shape, found by the name next to them. These are guesses, so
# they are only MEDIUM and the hook does not block on them.
ASSIGNED = (
    ("assigned-secret", re.compile(
        r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token)[\"']?\s*[:=]\s*"
        r"[\"'](?=[^\"']*[0-9])(?=[^\"']*[a-z])(?![^\"']*(?:example|\$\{|<))[^\"'\s]{12,}[\"']")),
    # NAME=value in an env file, ENV NAME value in a Dockerfile, or name: value in YAML.
    ("unquoted-secret", re.compile(
        r"^\s*(?:(?:export\s+|-\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY)="
        r"|(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY)[=\s]\s*"
        r"|(?i:(?:-\s+)?[a-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)):\s+)"
        r"(?=\S*[0-9])(?=\S*[A-Za-z])(?!/|(?i:\S*(?:example|your)))[^\s\"'$<{(\[,;]{12,}\s*(?:#.*)?$")),
)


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


def secret_name(path):
    base = path.rsplit("/", 1)[-1]
    return bool(BLOCKED_NAME.match(base)) and not ALLOWED_NAME.match(base)


def secrets_in(line):
    """Yield (rule, severity, value) for a line. Callers must not print value."""
    rules = [("MEDIUM", name, regex) for name, regex in ASSIGNED]
    if any(hint in line for hint in HINTS):
        rules += [("MEDIUM" if name == "google-api-key" else "HIGH", name, regex)
                  for name, hints, regex in SECRETS if any(hint in line for hint in hints)]
    for level, name, regex in rules:
        for start in range(0, max(len(line) - OVERLAP, 1), PIECE - OVERLAP):
            match = regex.search(line[start:start + PIECE])
            if match:
                yield name, level, match.group(0)
                break


def decode(data):
    """A file's text. PowerShell writes UTF-16 with a BOM. A NUL does not make a file
    safe to skip: without them, UTF-16 with no BOM and keys inside a binary still read."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.replace(b"\0", b"").decode("utf-8", "replace")


def printable(text):
    """Escape control characters, so a file name cannot forge a line of output."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: "\\x%02x" % ord(m.group(0)), text)


def scan_files(root, names, project):
    """Scan names. project: every file in the project, to find each firebase.json."""
    out, files, unread = [], {}, []
    for name in sorted(names):
        full = os.path.join(root, name)
        # A submodule, a symlink, or a file deleted from the working tree.
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        if secret_name(name.replace(os.sep, "/")):
            out.append(finding("secret-file", "HIGH", name, 0,
                               "a key or env file that git does not ignore"))
        files[name.replace(os.sep, "/")] = full
        try:
            if os.path.getsize(full) > MAX_FILE:
                unread.append(name + ": not scanned, over 50 MB")
                continue
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError:
            unread.append(name + ": not scanned, unreadable")
            continue
        for number, line in enumerate(decode(data).split("\n"), 1):
            for rule, level, _ in secrets_in(line):
                out.append(finding(rule, level, name, number, "possible secret (value not shown)"))
    configs = {name.replace(os.sep, "/"): os.path.join(root, name) for name in project
               if os.path.basename(name) == "firebase.json" and os.path.isfile(os.path.join(root, name))
               and not os.path.islink(os.path.join(root, name))}
    rules, errors = firebase_check.check_files(root, files, configs)
    return out + rules, unread + ["Firebase check: " + message for message in errors]


def scan_history(root):
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ScanError("history needs a full clone; run git fetch --unshallow first")
    cmd = ["git", "-C", root, "-c", "core.quotepath=off", "log", "--all", "-p", "-U0", "--no-color",
           "--no-ext-diff", "--no-textconv", "--text", "--diff-merges=first-parent", "--format=commit %H"]
    out, seen = [], set()
    commit, path, in_hunk = "", "?", False
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for raw in proc.stdout:
            line = raw.replace(b"\0", b"").decode("utf-8", "replace").rstrip("\n")
            if line.startswith("commit "):
                commit, in_hunk = line[7:19], False
            elif line.startswith("diff --git "):
                path, in_hunk = line.rsplit(" b/", 1)[-1], False
            elif line.startswith("@@"):
                in_hunk = True
            elif not in_hunk and line.startswith(("new file mode", "rename to ", "copy to ")):
                name = path.rstrip("\"")  # git quotes a path with odd characters
                if secret_name(name) and ("secret-file", name, "") not in seen:
                    seen.add(("secret-file", name, ""))
                    out.append(finding("secret-file", "HIGH", name, 0,
                                       "a key or env file added in commit " + commit))
            elif in_hunk and line.startswith("+"):
                for rule, level, value in secrets_in(line[1:]):
                    if (rule, path, value) not in seen:
                        seen.add((rule, path, value))
                        out.append(finding(rule, level, path, 0, "possible secret added in commit "
                                           + commit + " (value not shown)"))
    if proc.returncode != 0:
        raise ScanError("git log failed in %s" % root)
    return out


def pushed_base(root):
    """The commit that the feature just pushed from this branch started from."""
    def ask(*args):
        try:
            return os.fsdecode(git(root, *args)).strip()
        except ScanError:
            return ""

    branch = ask("symbolic-ref", "--quiet", "--short", "HEAD")
    pushed = ask("rev-parse", "--symbolic-full-name", "@{push}") or ask(
        "rev-parse", "--symbolic-full-name", "--verify", "--quiet", "refs/remotes/origin/" + branch)
    if not branch or not pushed:
        raise ScanError("this branch has not been pushed; use --base REF, or push it first")
    remote = "refs/remotes/%s/" % pushed.split("/")[2]
    default = ask("rev-parse", "--symbolic-full-name", "--verify", "--quiet", remote + "HEAD")
    for name in ("main", "master"):
        default = default or ask("rev-parse", "--symbolic-full-name", "--verify", "--quiet", remote + name)
    if default and default != pushed:
        base = ask("merge-base", default, pushed)
        if base and base != ask("rev-parse", pushed):
            return base
    # The default branch, or a branch already merged into it: undo the last push.
    log = ask("log", "--walk-reflogs", "--format=%H %gs", pushed).splitlines()
    last = next((k for k, entry in enumerate(log) if entry.endswith("update by push")), None)
    if last is None:
        raise ScanError("no push from this computer is on record; use --base REF")
    if last + 1 == len(log):
        raise ScanError("this was the first push, so everything is new; use --mode full")
    return log[last + 1].split()[0]


def scan(args):
    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        raise ScanError("not a directory: %s" % args.root)
    root = os.fsdecode(git(root, "rev-parse", "--show-toplevel")).rstrip("\r\n")
    if args.mode == "history":
        return scan_history(root), []
    untracked = paths(git(root, "ls-files", "--others", "--exclude-standard", "-z"))
    project = paths(git(root, "ls-files", "-z")) | untracked
    if args.mode == "full":
        return scan_files(root, project, project)
    if args.base.startswith("-"):
        raise ScanError("--base is not a commit")
    if args.pushed:
        args.base = pushed_base(root)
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
    start = parser.add_mutually_exclusive_group()
    start.add_argument("--base", default="HEAD", help="diff mode: compare with this commit")
    start.add_argument("--pushed", action="store_true",
                       help="diff mode: check the feature that was just pushed")
    parser.add_argument("--root", default=".", help="project directory (default: current)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        findings, errors = scan(args)
    except (OSError, ScanError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 2
    findings.sort(key=lambda f: (LEVELS.index(f["severity"]), f["path"], f["line"]))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")  # a file name may not be valid text
    if args.json:
        print(json.dumps({"mode": args.mode, "findings": findings, "errors": errors}, indent=2))
    else:
        for item in findings:
            print(printable("%(severity)-8s %(rule)s  %(path)s:%(line)s  %(message)s" % item))
        if args.pushed and args.mode == "diff":
            print("compared with %s" % args.base)
        print("%s scan: %d finding(s)" % (args.mode, len(findings)))
    for message in errors:
        print(printable("error: %s" % message), file=sys.stderr)
    if errors:
        return 2
    return int(any(f["severity"] in LEVELS[:2] for f in findings))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
