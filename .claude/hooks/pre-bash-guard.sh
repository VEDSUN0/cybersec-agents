#!/usr/bin/env bash
# Claude Code PreToolUse hook for the Bash and PowerShell tools. Reads the hook JSON on
# stdin and denies
#   - git commit / git push that would ship a blocked file name or a secret,
#   - an active scanner aimed at a host that project.production_domains blocks, or at
#     any host other than the project.staging_url host, and
#   - any PowerShell command that mentions git commit, git push, or a scanner, since only
#     Bash commands are parsed; those must go through the Bash tool.
# The production rule comes from scripts/lib/common.sh (prod_match); it is not reimplemented here.
#
# Allow: exit 0, empty stdout. Deny: exit 0, one PreToolUse deny JSON object on stdout.
# Internal failure: exit 2 with "error:" on stderr. Claude Code lets a call through on any
# other non-zero status, so the EXIT trap turns every other failure into exit 2.
set -euo pipefail
umask 077
export LC_ALL=C
unset CDPATH

readonly PREFIX='pre-bash-guard: '

PY=""
tmp=""
scanner=""
guard_loaded=0
staging_host=""
prod=()
records=()

# shellcheck disable=SC2317,SC2329  # run by the EXIT trap
on_exit() {
  local rc=$?
  if [[ -n "$tmp" ]]; then rm -rf -- "$tmp" 2> /dev/null || true; fi
  if (( rc != 0 && rc != 2 )); then
    printf 'error: %sinternal failure (status %s), so the command is blocked\n' "$PREFIX" "$rc" >&2
    exit 2
  fi
}
trap on_exit EXIT

# Turns the hook JSON (stdin) into NUL-separated records: kind, value, ..., "end".
#   deny REASON | commit DIR | push DIR | untracked DIR | scan SCANNER | host HOST
# The Python programs are single-quoted bash strings, so they never contain a single
# quote (SQ stands in) or a backquote (BQ stands in; the repo lint rejects backquotes).
# shellcheck disable=SC2016  # the $ signs are Python text, not bash expansions
PARSER='
import json
import re
import shlex
import sys
import urllib.parse

SCANNERS = frozenset((
    "nuclei", "zap", "zap-baseline", "zap-full-scan", "zap-api-scan", "zaproxy",
    "sqlmap", "nikto", "ffuf", "gobuster",
))
WRAPPERS = {
    "sudo": (frozenset(("-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T")), 0),
    "env": (frozenset(("-u", "--unset", "-C", "--chdir")), 0),
    "time": (frozenset(("-f", "--format", "-o", "--output")), 0),
    "timeout": (frozenset(("-s", "--signal", "-k", "--kill-after")), 1),
    "nohup": (frozenset(), 0),
    "nice": (frozenset(("-n", "--adjustment")), 0),
    "exec": (frozenset(("-a",)), 0),
    "xargs": (frozenset(("-a", "--arg-file", "-d", "--delimiter", "-E", "-I", "-L", "-n",
                         "--max-args", "-P", "--max-procs", "-s", "--max-chars")), 0),
    "command": (frozenset(), 0),
    "wsl": (frozenset(("-d", "--distribution", "-u", "--user", "--cd")), 0),
    "python": (frozenset(("-W", "-X")), 0),
    "python3": (frozenset(("-W", "-X")), 0),
    "py": (frozenset(("-W", "-X")), 0),
    "perl": (frozenset(), 0),
}
PS_GUARDED = re.compile(r"\bgit(?:\.exe)?\b.*\b(?:commit|push)\b|\b(?:%s)\b"
                        % "|".join(sorted(SCANNERS)), re.I | re.S)
SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh"))
SHELL_VALUE_OPTS = frozenset(("-o", "+o", "-O", "+O", "--rcfile", "--init-file"))
RESERVED = frozenset(("!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done",
                      "while", "until", "esac"))
CONTAINER_RUNNERS = frozenset(("docker", "podman"))
CONTAINER_RUN = frozenset(("run", "exec"))
TARGET_FILE_FLAGS = frozenset(("-l", "-list", "--list", "-iL", "-m", "-r", "-config",
                               "--config", "-request"))
SCANNER_FILE_FLAGS = {"sqlmap": frozenset(("-c", "-g"))}
GIT_VALUE_OPTS = frozenset(("-c", "--namespace", "--config-env", "--super-prefix"))
GIT_REPO_OPTS = ("--git-dir", "--work-tree")
STRIP_EXTS = frozenset(("exe", "py", "sh", "pl", "bat"))
PUNCT = frozenset("();<>|&")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
HOST_RE = re.compile(r"^[a-z0-9.-]+$")
DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
SUB = "$SUB"
HEREDOC = "\x01"
MAX_DEPTH = 8
SQ, DQ, BQ = chr(39), chr(34), chr(96)
QUOTES = SQ + DQ


class Deny(Exception):
    pass


class Ctx:
    def __init__(self):
        self.records = []
        self.added = set()
        self.forced = False


def base(word):
    name = re.split(r"[\\/]", word)[-1].lower().split(":", 1)[0].split("@", 1)[0]
    stem, dot, ext = name.rpartition(".")
    return stem if dot and ext in STRIP_EXTS else name


def join(cwd, d):
    if cwd is None or "$" in d or BQ in d or d == "-":
        return None
    if d.startswith(("/", "~", "\\")) or DRIVE_RE.match(d):
        return d
    return cwd.rstrip("/\\") + "/" + d


def heredoc_word(s, i):
    n = len(s)
    while i < n and s[i] in " \t":
        i += 1
    word, quoted = [], False
    while i < n and s[i] not in " \t\n;&|()<>":
        c = s[i]
        if c in QUOTES:
            j = s.find(c, i + 1)
            if j < 0:
                raise Deny("cannot parse command: unterminated quote")
            word.append(s[i + 1:j])
            quoted, i = True, j + 1
        elif c == "\\":
            word.append(s[i + 1:i + 2])
            quoted, i = True, i + 2
        else:
            word.append(c)
            i += 1
    if not word:
        raise Deny("cannot parse command: here-document has no delimiter")
    return "".join(word), quoted, i


def body_substitutions(line, inners):
    k = 0
    while k < len(line):
        if line.startswith("\\", k):
            k += 2
        elif line.startswith("$(", k):
            end = walk(line, k + 2, True)[3]
            inners.append(line[k + 2:end])
            k = end + 1
        elif line.startswith(BQ, k):
            j = line.find(BQ, k + 1)
            if j < 0:
                raise Deny("cannot parse command: unterminated backquote")
            inners.append(line[k + 1:j])
            k = j + 1
        else:
            k += 1


def skip_bodies(s, i, pending, bodies, inners):
    n = len(s)
    for delim, strip, quoted, idx in pending:
        lines = []
        while i < n:
            j = s.find("\n", i)
            j = n if j < 0 else j
            line, i = s[i:j], j + 1
            if (line.lstrip("\t") if strip else line) == delim:
                break
            if not quoted:
                body_substitutions(line, inners)
            lines.append(line)
        bodies[idx] = "\n".join(lines)
    return min(i, n)


def walk(s, i, nested):
    out, inners, bodies, pending = [], [], [], []
    n, depth, quote = len(s), 0, ""
    while i < n:
        c = s[i]
        if quote == SQ:
            out.append(c)
            i += 1
            if c == SQ:
                quote = ""
            continue
        if c == "\\":
            if not s.startswith("\n", i + 1):
                out.append(s[i:i + 2])
            i += 2
            continue
        if c == BQ:
            j = i + 1
            while j < n and s[j] != BQ:
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                raise Deny("cannot parse command: unterminated backquote")
            inners.append(s[i + 1:j])
            out.append(SUB)
            i = j + 1
            continue
        if s.startswith("$(", i) or (not quote and c in "<>" and s.startswith("(", i + 1)):
            end = walk(s, i + 2, True)[3]
            if not s.startswith("$((", i):
                inners.append(s[i + 2:end])
            out.append(SUB)
            i = end + 1
            continue
        if quote == DQ:
            if c == DQ:
                quote = ""
            out.append(c)
            i += 1
            continue
        if c in QUOTES:
            quote = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t\n;&|()"):
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            if nested and depth == 0:
                return "".join(out), inners, bodies, i
            depth = max(depth - 1, 0)
        elif s.startswith("<<<", i):
            out.append("<<<")
            i += 3
            continue
        elif s.startswith("<<", i):
            k = i + 2
            strip = s.startswith("-", k)
            delim, quoted, end = heredoc_word(s, k + 1 if strip else k)
            pending.append((delim, strip, quoted, len(bodies)))
            out.append(" << " + HEREDOC + str(len(bodies)) + " ")
            bodies.append("")
            i = end
            continue
        elif c == "\n":
            out.append(";")
            i += 1
            if pending:
                i = skip_bodies(s, i, pending, bodies, inners)
                pending = []
            continue
        out.append(c)
        i += 1
    if quote or nested:
        raise Deny("cannot parse command: unbalanced quote or parenthesis")
    return "".join(out), inners, bodies, n


def parse_line(src, cwd, depth, tainted, ctx):
    if depth > MAX_DEPTH:
        raise Deny("cannot parse command: shell nesting is too deep")
    outer, inners, bodies, _ = walk(src, 0, False)
    for inner in inners:
        parse_line(inner, cwd, depth + 1, tainted, ctx)
    lex = shlex.shlex(outer, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        tokens = list(lex)
    except ValueError:
        raise Deny("cannot parse command: unbalanced quote")
    run_tokens(tokens, bodies, cwd, depth, tainted, ctx)


def run_tokens(tokens, bodies, cwd, depth, tainted, ctx):
    stack, argv, piped, redir, body = [], [], False, False, None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok or not set(tok) <= PUNCT:
            argv.append(tok)
            continue
        if "<" in tok or ">" in tok:
            target = tokens[i] if i < len(tokens) else ""
            i += 1
            if tok == "<<" and target.startswith(HEREDOC):
                body = bodies[int(target[1:])]
            elif "<" in tok:
                redir = True
            continue
        cwd = simple(argv, cwd, piped, redir, body, depth, tainted, ctx)
        argv, redir, body = [], False, None
        piped = tok.replace("(", "") in ("|", "|&")
        for ch in tok:
            if ch == "(":
                stack.append(cwd)
            elif ch == ")" and stack:
                cwd = stack.pop()
    simple(argv, cwd, piped, redir, body, depth, tainted, ctx)


def skip_wrapper(argv, value_opts, operands):
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--":
            i += 1
            break
        if ASSIGN_RE.match(a):
            i += 1
            continue
        if not a.startswith("-") or a == "-":
            break
        i += 2 if a in value_opts else 1
    return argv[i + operands:]


def shell_args(argv, cwd, stdin_other, body, depth, tainted, ctx):
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--":
            i += 1
            break
        if a in SHELL_VALUE_OPTS:
            i += 2
            continue
        if a[:1] not in ("-", "+") or len(a) < 2:
            break
        if a[0] == "-" and a[1] != "-" and "c" in a[1:]:
            if i + 1 >= len(argv):
                raise Deny("cannot parse command: sh -c has no command string")
            parse_line(argv[i + 1], cwd, depth + 1, tainted, ctx)
            return None
        i += 1
    if i < len(argv):
        return argv[i:]
    if body is not None:
        parse_line(body, cwd, depth + 1, tainted, ctx)
    elif stdin_other:
        raise Deny("a shell reads its commands from stdin, so they cannot be checked")
    return None


def simple(argv, cwd, piped, redir, body, depth, tainted, ctx):
    xargs = False
    while True:
        k = 0
        while k < len(argv) and (argv[k] in RESERVED or ASSIGN_RE.match(argv[k])):
            k += 1
        argv = argv[k:]
        if not argv:
            return cwd
        name = base(argv[0])
        if name in SHELLS:
            argv = shell_args(argv, cwd, piped or redir, body, depth, tainted or xargs, ctx)
            if argv is None:
                return cwd
            continue
        if name == "command" and argv[1:2] in (["-v"], ["-V"]):
            return cwd
        spec = WRAPPERS.get(name)
        if spec is None:
            break
        xargs = xargs or name == "xargs"
        argv = skip_wrapper(argv, *spec)
    if name in ("cd", "pushd"):
        ops = [a for a in argv[1:] if a == "-" or not a.startswith("-")]
        return join(cwd, ops[0] if ops else "~")
    if name == "popd":
        return None
    if name == "eval":
        parse_line(" ".join(argv[1:]), cwd, depth + 1, tainted or xargs, ctx)
        return cwd
    if name == "git":
        git(argv, cwd, ctx)
        return cwd
    stdin = piped or redir or body is not None or xargs or tainted
    if name in CONTAINER_RUNNERS:
        container(argv, stdin, ctx)
    elif name in SCANNERS:
        scan(name, argv[1:], (), stdin, ctx)
    elif ("$" in argv[0] or BQ in argv[0]) and any("://" in a for a in argv[1:]):
        raise Deny("a command whose program name uses shell expansion has a URL argument, "
                   "so its target cannot be checked")
    return cwd


def git(argv, cwd, ctx):
    d, i = cwd, 1
    while i < len(argv):
        a = argv[i]
        if a == "-C":
            d = join(d, argv[i + 1]) if i + 1 < len(argv) else None
            i += 2
        elif a.split("=", 1)[0] in GIT_REPO_OPTS:
            d = None
            i += 1 if "=" in a else 2
        elif a in GIT_VALUE_OPTS:
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            break
    sub = argv[i] if i < len(argv) else ""
    if sub in ("add", "stage"):
        if any(a == "--force" or re.match(r"^-[A-Za-z]*f", a) for a in argv[i + 1:]):
            ctx.forced = True
        ctx.added.add(d)
    elif sub in ("commit", "push"):
        if d is None:
            raise Deny("cannot tell which directory git %s runs in, so it cannot be "
                       "checked for secrets" % sub)
        if sub == "commit" and ctx.forced:
            raise Deny("git add --force and git commit in one command cannot be checked; "
                       "run git add first")
        if sub == "commit" and None in ctx.added:
            raise Deny("cannot tell which directory git add runs in, so the commit after it "
                       "cannot be checked; run git add first")
        if sub == "commit":
            ctx.records.extend(("untracked", a) for a in sorted(ctx.added))
        ctx.records.append((sub, d))


def container(argv, stdin, ctx):
    run = next((k for k, a in enumerate(argv) if a in CONTAINER_RUN), None)
    if run is None:
        return
    for k in range(run + 1, len(argv)):
        name = base(argv[k])
        if name in SCANNERS:
            scan(name, argv[k + 1:], argv[run + 1:k], stdin, ctx)
            return


def piece_host(piece, name, strict):
    if "://" in piece:
        try:
            host = urllib.parse.urlsplit(piece).hostname
        except ValueError:
            host = None
        if host and HOST_RE.match(host):
            return host
        if strict:
            raise Deny("%s has a target URL whose host cannot be checked" % name)
        return None
    head = re.split(r"[/:]", piece.lstrip("/"), 1)[0].lower()
    if HOST_RE.match(head) and ("." in head or head == "localhost"):
        return head
    return None


def values(tok):
    flag, eq, value = tok.partition("=")
    return (value if eq and flag.startswith("-") else tok).split(",")


def scan(name, args, pre, stdin, ctx):
    if stdin:
        raise Deny("%s may read its targets from stdin, so they cannot be checked" % name)
    file_flags = TARGET_FILE_FLAGS | SCANNER_FILE_FLAGS.get(name, frozenset())
    hosts, urls = [], []
    for tok in pre:
        hosts += [h for h in (piece_host(p, name, False) for p in values(tok)) if h]
    for tok in args:
        if "$" in tok or BQ in tok:
            raise Deny("%s has an argument that uses shell expansion, so its target cannot "
                       "be checked" % name)
        flag = tok.split("=", 1)[0]
        if flag in file_flags:
            raise Deny("%s reads targets from a file (%s), so they cannot be checked"
                       % (name, flag))
        hosts += [h for h in (piece_host(p, name, True) for p in values(tok)) if h]
        urls += [h for h in (piece_host(p, name, True) for p in values(tok) if "://" in p) if h]
    ctx.records.append(("scan", name))
    ctx.records.extend(("host", h) for h in dict.fromkeys(hosts))
    ctx.records.extend(("urlhost", h) for h in dict.fromkeys(urls))


def check(raw):
    try:
        payload = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise Deny("cannot parse hook input: stdin is not JSON")
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_name"), str):
        raise Deny("cannot parse hook input: expected an object with a tool_name")
    if payload["tool_name"] not in ("Bash", "PowerShell"):
        return []
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or "\0" in command:
        raise Deny("cannot parse hook input: tool_input.command is not a string")
    if payload["tool_name"] == "PowerShell":
        if PS_GUARDED.search(command):
            raise Deny("run git commit, git push, and active scanners with the Bash tool, "
                       "where this hook can check them")
        return []
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd or "\0" in cwd:
        cwd = None
    ctx = Ctx()
    parse_line(command, cwd, 0, False, ctx)
    return ctx.records


def main():
    try:
        records = check(sys.stdin.buffer.read())
    except Deny as exc:
        records = [("deny", str(exc))]
    except RecursionError:
        records = [("deny", "cannot parse command: nesting is too deep")]
    fields = [f for rec in records for f in rec] + ["end"]
    sys.stdout.buffer.write(b"".join(f.encode("utf-8", "replace") + b"\0" for f in fields))


main()
'

# Secret scanner. argv[1] picks the input on stdin:
#   diff   unified diff: check added lines
#   files  NUL-separated paths relative to the cwd: check whole files
#   leaks  gitleaks JSON report: report its first finding
# Prints "rule<TAB>location" for the first hit, or nothing. Never prints a matched value.
SCAN='
import json
import re
import sys

RULES = tuple((name, re.compile(pattern)) for name, pattern in (
    ("aws-access-key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    ("github-pat", r"\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("sk-api-key", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("stripe-key", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
))
MAX_FILE = 1 << 20


def rule_for(text):
    for name, rx in RULES:
        if rx.search(text):
            return name
    return None


def scan_diff(text):
    path, in_hunk = "?", False
    for line in text.split("\n"):
        if line.startswith("diff --git "):
            path, in_hunk = line.rsplit(" b/", 1)[-1], False
        elif not in_hunk and line.startswith("+++ "):
            path = line[4:][2:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            rule = rule_for(line[1:])
            if rule:
                return rule, path
    return None


def scan_files(raw):
    for name in (n.decode("utf-8", "surrogateescape") for n in raw.split(b"\0") if n):
        try:
            with open(name, "rb") as fh:
                data = fh.read(MAX_FILE)
        except OSError:
            continue
        rule = rule_for(data.decode("utf-8", "replace"))
        if rule:
            return rule, name
    return None


def scan_leaks(raw):
    report = json.loads(raw.decode("utf-8") or "[]")
    if not isinstance(report, list):
        raise ValueError("gitleaks report is not a list")
    if not report:
        return None
    first = report[0] if isinstance(report[0], dict) else {}
    where = "%s:%s" % (first.get("File", "?"), first.get("StartLine", "?"))
    return "gitleaks:%s" % first.get("RuleID", "unknown"), where


def main():
    raw = sys.stdin.buffer.read()
    mode = sys.argv[1]
    if mode == "diff":
        hit = scan_diff(raw.decode("utf-8", "replace"))
    elif mode == "files":
        hit = scan_files(raw)
    elif mode == "leaks":
        hit = scan_leaks(raw)
    else:
        raise SystemExit("unknown mode")
    if hit:
        rule, where = (re.sub(r"[\t\r\n]", " ", str(v)) for v in hit)
        sys.stdout.buffer.write(("%s\t%s\n" % (rule, where)).encode("utf-8", "replace"))


main()
'

# deny REASON: print the PreToolUse deny decision and stop with exit 0.
deny() {
  local reason="$PREFIX$1"
  if [[ -z "$PY" ]]; then
    printf 'error: %s\n' "$reason" >&2
    exit 2
  fi
  GUARD_REASON="$reason" "$PY" -I -c '
import json, os, sys
decision = {"hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": os.environ["GUARD_REASON"],
}}
sys.stdout.buffer.write((json.dumps(decision) + "\n").encode("ascii"))
'
  exit 0
}

# On Windows python3 is usually the Microsoft Store stub, so Git Bash tries python first.
run_parser() {
  local cand rec cands=(python3 python)
  if [[ "${OSTYPE:-}" == msys* || "${OSTYPE:-}" == cygwin* ]]; then cands=(python python3); fi
  for cand in "${cands[@]}"; do
    records=()
    while IFS= read -r -d '' rec; do
      records+=("$rec")
    done < <("$cand" -I -c "$PARSER" 2> /dev/null <<< "$payload")
    if (( ${#records[@]} % 2 == 1 )) && [[ "${records[${#records[@]}-1]}" == "end" ]]; then
      PY="$cand"
      return 0
    fi
  done
  return 1
}

ensure_tmp() {
  if [[ -z "$tmp" ]]; then tmp="$(mktemp -d)"; fi
}

blocked_name() {
  local name="${1##*/}" rc=1
  shopt -s nocasematch
  case "$name" in
    .env.example) rc=1 ;;
    .env|.env.*|*.pem|*.key) rc=0 ;;
  esac
  shopt -u nocasematch
  return "$rc"
}

git_to() {
  local file="$1" dir="$2" label="$3"
  shift 3
  git -C "$dir" -c core.quotepath=off "$@" >> "$file" 2> /dev/null \
    || deny "git failed while checking $label for secrets, so it is blocked"
}

check_names() {
  local name
  while IFS= read -r -d '' name; do
    if [[ -n "$name" ]] && blocked_name "$name"; then
      deny "$2 would add $name, a file that must stay out of git (.env, .env.*, *.pem, *.key)"
    fi
  done < "$1"
}

report_hit() {
  local rule where
  [[ -n "$2" ]] || return 0
  IFS=$'\t' read -r rule where <<< "$2"
  deny "$1 would add a value matching secret rule $rule in $where (value not shown)"
}

# check_git KIND DIR: KIND is commit, push, or untracked (a git add before a commit).
check_git() {
  local kind="$1" dir="$2" label inside hit
  case "$kind" in
    commit) label="git commit" ;;
    push) label="git push" ;;
    untracked) label="git add then git commit" ;;
  esac
  dir="${dir/#\~/$HOME}"
  command -v git > /dev/null 2>&1 || deny "git is not on PATH, so $label cannot be checked"
  [[ -d "$dir" ]] || deny "$label runs in a directory that does not exist, so it cannot be checked"
  if ! inside="$(git -C "$dir" rev-parse --is-inside-work-tree 2> /dev/null)" \
    || [[ "$inside" != "true" ]]; then
    return 0
  fi
  # ls-files lists only what is under its directory, but git add in a
  # subdirectory can stage files anywhere in the repo.
  if [[ "$kind" == "untracked" ]]; then
    dir="$(git -C "$dir" rev-parse --show-toplevel 2> /dev/null)" \
      || deny "git failed while checking $label for secrets, so it is blocked"
  fi
  ensure_tmp
  : > "$tmp/names"
  : > "$tmp/diff"
  case "$kind" in
    commit)
      git_to "$tmp/names" "$dir" "$label" diff --cached --name-only -z --diff-filter=ACMR
      git_to "$tmp/names" "$dir" "$label" diff --name-only -z --diff-filter=ACMR
      git_to "$tmp/diff" "$dir" "$label" diff --cached --no-color --no-ext-diff -U0
      git_to "$tmp/diff" "$dir" "$label" diff --no-color --no-ext-diff -U0
      ;;
    push)
      git_to "$tmp/names" "$dir" "$label" log --name-only -z --format= --diff-filter=ACMR \
        HEAD --branches --tags --not --remotes
      git_to "$tmp/diff" "$dir" "$label" log -p --format= --no-color --no-ext-diff -U0 \
        HEAD --branches --tags --not --remotes
      ;;
    untracked)
      git_to "$tmp/names" "$dir" "$label" ls-files --others --exclude-standard -z
      ;;
  esac
  check_names "$tmp/names" "$label"
  if [[ "$kind" == "untracked" ]]; then
    hit="$(cd -- "$dir" && "$PY" -I -c "$SCAN" files < "$tmp/names")" \
      || deny "the secret scan failed while checking $label, so it is blocked"
  else
    hit="$("$PY" -I -c "$SCAN" diff < "$tmp/diff")" \
      || deny "the secret scan failed while checking $label, so it is blocked"
  fi
  report_hit "$label" "$hit"
  if [[ "$kind" != "untracked" ]] && command -v gitleaks > /dev/null 2>&1; then
    run_gitleaks "$kind" "$dir" "$label"
  fi
}

run_gitleaks() {
  local kind="$1" dir="$2" label="$3" hit
  local report="$tmp/gitleaks.json"
  local args=(git --redact --no-banner --exit-code 0 --report-format json --report-path "$report")
  rm -f -- "$report"
  if [[ "$kind" == "commit" ]]; then
    args+=(--staged)
  else
    args+=("--log-opts=HEAD --branches --tags --not --remotes")
  fi
  gitleaks "${args[@]}" "$dir" > /dev/null 2>&1 \
    || deny "gitleaks failed while checking $label, so it is blocked"
  [[ -f "$report" ]] || deny "gitleaks wrote no report while checking $label, so it is blocked"
  hit="$("$PY" -I -c "$SCAN" leaks < "$report")" \
    || deny "could not read the gitleaks report for $label, so it is blocked"
  report_hit "$label" "$hit"
}

# read_guard_config CONFIG: the same checks as scripts/staging-guard.sh.
# Runs in a subshell, so die only ends the subshell. Prints one production entry per line.
# shellcheck disable=SC2154  # cfg_items, cfg_value, and lib_reason are set by common.sh
read_guard_config() {
  local entry entries=()
  config_list "$1" project production_domains
  for entry in ${cfg_items[@]+"${cfg_items[@]}"}; do
    entry="$(normalize_host "$entry")"
    valid_prod_entry "$entry" || die "staging guard: $lib_reason" 2
    entries+=("$entry")
  done
  config_scalar "$1" project staging_url
  staging_guard "$cfg_value" ${entries[@]+"${entries[@]}"} || die "staging guard: $lib_reason" 2
  printf '%s\n' "$parsed_host"
  if (( ${#entries[@]} > 0 )); then printf '%s\n' "${entries[@]}"; fi
}

load_guard() {
  local src="${BASH_SOURCE[0]}" here="." root lib cfg out line
  (( guard_loaded == 0 )) || return 0
  if [[ "$src" == */* ]]; then here="${src%/*}"; fi
  root="$(cd -- "${CLAUDE_PROJECT_DIR:-$here/../..}" 2> /dev/null && pwd -P)" \
    || deny "cannot find the project directory, so active scanner $scanner cannot be checked"
  lib="$root/scripts/lib/common.sh"
  cfg="$root/security-config.yaml"
  [[ -f "$lib" && -r "$lib" ]] \
    || deny "active scanner $scanner blocked: $lib is missing, so the production guard cannot run"
  [[ -f "$cfg" && -r "$cfg" ]] \
    || deny "active scanner $scanner blocked: $cfg is missing or unreadable (run scripts/setup.sh)"
  # shellcheck source=/dev/null
  source "$lib"
  if ! out="$(read_guard_config "$cfg" 2>&1)"; then
    out="${out//$'\n'/ }"
    deny "active scanner $scanner blocked: ${out#error: }"
  fi
  prod=()
  staging_host=""
  while IFS= read -r line; do
    if [[ -z "$staging_host" ]]; then
      staging_host="$line"
    elif [[ -n "$line" ]]; then
      prod+=("$line")
    fi
  done <<< "$out"
  guard_loaded=1
}

check_host() {
  # shellcheck disable=SC2154  # lib_reason is set by prod_match in common.sh
  if prod_match "$1" ${prod[@]+"${prod[@]}"}; then
    deny "active scanner $scanner targets a production host: $lib_reason"
  fi
}

# check_url_host HOST: a scanner URL must point at the staging_url host.
check_url_host() {
  local host
  host="$(normalize_host "$1")"
  [[ "$host" == "$staging_host" ]] \
    || deny "active scanner $scanner targets $host, which is not the staging_url host $staging_host"
}

payload=""
IFS= read -r -d '' payload || true

if ! run_parser; then
  printf 'error: %sno working python3 or python could read the hook input\n' "$PREFIX" >&2
  exit 2
fi

i=0
last=$(( ${#records[@]} - 1 ))
while (( i < last )); do
  kind="${records[i]}"
  value="${records[i+1]}"
  i=$(( i + 2 ))
  case "$kind" in
    deny) deny "$value" ;;
    commit|push|untracked) check_git "$kind" "$value" ;;
    scan) scanner="$value"; load_guard ;;
    host) check_host "$value" ;;
    urlhost) check_url_host "$value" ;;
    *) deny "unknown parser record: $kind" ;;
  esac
done
exit 0
