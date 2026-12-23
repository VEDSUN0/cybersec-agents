#!/usr/bin/env bash
# Claude Code PreToolUse hook for the Bash, Monitor, PowerShell, and MCP tools. Reads the hook
# JSON on stdin and denies
#   - git commit / git push that would ship a blocked file name or a secret,
#   - an active scanner aimed at a host that project.production_domains blocks, or at
#     any host other than the project.staging_url host, and
#   - any PowerShell command that mentions git commit, git push, or a scanner, since only
#     Bash syntax is parsed; those must go through the Bash tool.
# It asks the user before a command in DB_CHANGES or SQL_CHANGE, or an MCP call that matches
# MCP_CHANGE or carries SQL_CHANGE to a database server, which can change a live database or its access rules. That is a reminder: it cannot see inside scripts.
# The production rule comes from scripts/lib/common.sh (prod_match); it is not reimplemented here.
#
# Allow: exit 0, empty stdout. Deny or ask: exit 0, one PreToolUse JSON object on stdout.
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
created=0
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
#   deny REASON | commit DIR | push DIR | untracked DIR | created "" | text COMMAND
#   scan SCANNER | host HOST | urlhost HOST | ask COMMAND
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
    "sqlmap", "nikto", "ffuf", "gobuster", "hydra", "medusa", "nmap", "masscan", "wfuzz",
    "feroxbuster", "dirsearch", "wpscan",
))
WRAPPERS = {
    "sudo": (frozenset(("-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-R",
                        "--user", "--group", "--host", "--prompt", "--close-from", "--chdir",
                        "--role", "--type", "--other-user", "--command-timeout",
                        "--chroot")), 0),
    "doas": (frozenset(("-u", "-C")), 0),
    "env": (frozenset(("-u", "--unset", "-C", "--chdir")), 0),
    "time": (frozenset(("-f", "--format", "-o", "--output")), 0),
    "timeout": (frozenset(("-s", "--signal", "-k", "--kill-after")), 1),
    "nohup": (frozenset(), 0),
    "setsid": (frozenset(), 0),
    "stdbuf": (frozenset(("-i", "-o", "-e", "--input", "--output", "--error")), 0),
    "ionice": (frozenset(("-c", "-n", "--class", "--classdata")), 0),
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
# Wrapper options that run the command in another directory.
CHDIR_OPTS = {"env": ("-C", "--chdir"), "sudo": ("-D", "--chdir"), "wsl": ("--cd",)}
PS_GUARDED = re.compile(r"\bgit(?:\.exe)?\b.*\b(?:commit|push)\b|\b(?:%s)\b"
                        % "|".join(sorted(SCANNERS)), re.I | re.S)
# Commands that change a live database: the program, then words that follow it in order.
DB_CHANGES = (
    ("firebase", "deploy"), ("firebase", "firestore:delete"), ("firebase", "firestore:bulkdelete"),
    ("firebase", "firestore:databases:delete"), ("firebase", "database:remove"),
    ("firebase", "database:set"), ("firebase", "database:update"), ("firebase", "database:import"),
    ("supabase", "db", "push"), ("supabase", "db", "reset"), ("supabase", "migration", "up"),
    ("prisma", "migrate", "reset"), ("prisma", "migrate", "deploy"), ("prisma", "db", "push"),
    ("drizzle-kit", "push"), ("dropdb",), ("mysqladmin", "drop"),
    ("redis-cli", "flushall"), ("redis-cli", "flushdb"),
    ("gcloud", "sql", "databases", "delete"), ("gcloud", "sql", "instances", "delete"),
    ("gcloud", "firestore", "databases", "delete"),
)
DB_ALIASES = {"firebase-tools": "firebase"}
# These work on the local database unless one of the options is there.
DB_LOCAL = {("supabase", "db", "reset"): ("--linked", "--db-url"),
            ("supabase", "migration", "up"): ("--linked", "--db-url")}
# Options that keep a command from changing a live database. "--dry-run=false" is not one.
DB_HARMLESS = {"firebase": ("--dry-run",), "supabase": ("--dry-run", "--local")}
HOST_IS_H = frozenset(("dropdb", "mysqladmin", "redis-cli"))  # -h names a host, not help
FIREBASE_DATA = frozenset(("firestore", "database", "storage", "dataconnect"))
SQL_CLIENTS = frozenset(("psql", "mysql", "mariadb", "mongosh", "mongo"))
SQL_CHANGE = re.compile(r"(?:\b(?:drop|truncate|delete\s+from)\s+[\w\"\[]"
                        r"|\b(?:disable|no\s+force)\s+row\s+level\s+security\b"
                        r"|\.(?:drop|dropDatabase|deleteMany)\s*\()", re.I)
MCP_CHANGE = re.compile(r"apply_migration|supabase.*(?:reset|merge|delete)_branch|firestore_delete"
                        r"|(?:drop|reset)[_-]?(?:database|collection|table)|delete[_-]many", re.I)
MCP_DATABASE = re.compile(r"sql|query|supabase|postgres|database|mongo", re.I)
# Programs that run the program named in one of their arguments.
LAUNCHERS = frozenset(("npx", "pnpx", "bunx", "npm", "pnpm", "yarn", "bun", "dotenv", "docker",
                       "podman", "docker-compose"))
PS_DB = re.compile(r"\b(?:%s)" % "|".join(
    [r"\b.*\b".join(map(re.escape, words)) + r"\b" for words in DB_CHANGES]
    + [r"(?:%s)\b.*%s" % ("|".join(sorted(SQL_CLIENTS)), SQL_CHANGE.pattern)]), re.I | re.S)
SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh"))
SHELL_VALUE_OPTS = frozenset(("-o", "+o", "-O", "+O", "--rcfile", "--init-file"))
RESERVED = frozenset(("!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done",
                      "while", "until", "esac"))
CONTAINER_RUNNERS = frozenset(("docker", "podman"))
CONTAINER_RUN = frozenset(("run", "exec"))
TARGET_FILE_FLAGS = frozenset(("-l", "-list", "--list", "-iL", "-m", "-r", "-config",
                               "--config", "-request"))
# Scanners whose options differ from TARGET_FILE_FLAGS. nmap -iR picks random targets.
SCANNER_FILE_FLAGS = {
    "sqlmap": TARGET_FILE_FLAGS | {"-c", "-g"}, "hydra": ("-M",), "medusa": ("-H",),
    "nmap": ("-iL", "-iR"), "masscan": ("-iL", "-c", "--conf", "--includefile"), "wfuzz": ("--recipe",),
    "feroxbuster": ("--stdin", "--resume-from"), "dirsearch": ("-l", "--urls-file", "--stdin"),
    "wpscan": (),
}
# Scanners that take targets as bare words: how many words are targets, and the options
# that take a value. An option missing here only makes the hook stricter.
BARE_TARGETS = {
    "hydra": (1, frozenset(("-l", "-L", "-p", "-P", "-e", "-C", "-o", "-b", "-t", "-T", "-w",
                            "-W", "-c", "-s", "-x", "-m"))),
    "nmap": (None, frozenset(("-p", "-oN", "-oX", "-oG", "-oA", "-e", "-g", "--script",
                              "--script-args", "--top-ports", "--exclude-ports", "--max-rate",
                              "--min-rate", "--max-retries", "--host-timeout", "--scan-delay"))),
    "masscan": (None, frozenset(("-p", "--ports", "--rate", "-e", "-oX", "-oJ", "-oL", "-oG"))),
}
# The option that names the target, so its value is a host even without a scheme.
TARGET_FLAGS = {
    "nuclei": ("-u", "-target", "--target"), "sqlmap": ("-u", "--url"),
    "nikto": ("-h", "-host", "--host"), "ffuf": ("-u",), "gobuster": ("-u", "--url"),
    "zap-baseline": ("-t",), "zap-full-scan": ("-t",), "zap-api-scan": ("-t",),
    "zap": ("-quickurl",), "zaproxy": ("-quickurl",), "medusa": ("-h",), "wfuzz": ("-u",),
    "feroxbuster": ("-u", "--url"), "dirsearch": ("-u", "--url"), "wpscan": ("--url",),
}
GIT_ENV_RE = re.compile(r"^GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR)=")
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
        self.git_env = False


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
        if not quote and s.startswith("$" + SQ, i):
            j = i + 2
            while j < n and s[j] != SQ:
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                raise Deny("cannot parse command: unbalanced quote or parenthesis")
            body = s[i + 2:j]
            out.append(SUB if "\\" in body else SQ + body + SQ)
            i = j + 1
            continue
        if s.startswith("$(", i) or (not quote and c in "<>" and s.startswith("(", i + 1)):
            end = walk(s, i + 2, True)[3]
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
            ctx.git_env = ctx.git_env or bool(GIT_ENV_RE.match(tok))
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


def option_values(args, name):
    for k, a in enumerate(args):
        flag, eq, value = a.partition("=")
        if flag == name:
            yield value if eq else "".join(args[k + 1:k + 2])


def database_change(argv, body):
    """The command to ask about when argv changes a live database, else None."""
    known = SQL_CLIENTS | {words[0] for words in DB_CHANGES}
    names = [DB_ALIASES.get(base(a), base(a)) for a in argv]
    places = range(len(argv)) if names[0] in LAUNCHERS else (0,)
    at = next((k for k in places if names[k] in known), None)
    if at is None:
        return None
    name, args = names[at], argv[at + 1:]
    if name in SQL_CLIENTS:
        found = SQL_CHANGE.search("\n".join(args + [body or ""]))
        return name + " with a command that removes data or access rules" if found else None
    options = args[:args.index("--")] if "--" in args else args
    harmless = ("--help",) + (() if name in HOST_IS_H else ("-h",)) + DB_HARMLESS.get(name, ())
    if any(a in harmless for a in options):
        return None
    flags = {a.split("=", 1)[0] for a in args}
    for words in DB_CHANGES:
        rest = iter([a.lower() for a in args])
        if words[0] != name or not all(word in rest for word in words[1:]):
            continue
        if words in DB_LOCAL and not flags & set(DB_LOCAL[words]):
            continue
        only = [t.split(":", 1)[0] for v in option_values(args, "--only") for t in v.split(",")]
        if words == ("firebase", "deploy") and only and not FIREBASE_DATA & set(only) \
                and not any("$" in target for target in only):
            continue
        return " ".join(words)
    return None


def simple(argv, cwd, piped, redir, body, depth, tainted, ctx):
    xargs, here = False, cwd
    while True:
        k = 0
        while k < len(argv) and (argv[k] in RESERVED or ASSIGN_RE.match(argv[k])):
            k += 1
        argv = argv[k:]
        if not argv:
            return cwd
        name = base(argv[0])
        if name in SHELLS:
            argv = shell_args(argv, here, piped or redir, body, depth, tainted or xargs, ctx)
            if argv is None:
                return cwd
            continue
        if name == "command" and argv[1:2] in (["-v"], ["-V"]):
            return cwd
        spec = WRAPPERS.get(name)
        if spec is None:
            break
        xargs = xargs or name == "xargs"
        rest = skip_wrapper(argv, *spec)
        opts = argv[1:len(argv) - len(rest)]
        if name == "env" and any(re.match(r"^-[A-Za-z0]*S|^--split-string", a) for a in opts):
            raise Deny("cannot parse command: env -S hides the command it runs")
        moves = CHDIR_OPTS.get(name, ())
        if any(a[:2] in moves or a.split("=", 1)[0] in moves for a in opts):
            here = None
        argv = rest
    if name in ("cd", "pushd"):
        ops = [a for a in argv[1:] if a == "-" or not a.startswith("-")]
        return join(cwd, ops[0] if ops else "~")
    if name == "popd":
        return None
    if name == "eval":
        parse_line(" ".join(argv[1:]), cwd, depth + 1, tainted or xargs, ctx)
        return cwd
    if name == "git":
        git(argv, here, ctx)
        return cwd
    change = database_change(argv, body)
    if change:
        ctx.records.append(("ask", change))
    stdin = piped or redir or body is not None or xargs or tainted
    if name in CONTAINER_RUNNERS:
        container(argv, stdin, ctx)
    elif name in SCANNERS:
        scan(name, argv[1:], (), stdin, ctx)
    elif "$" in argv[0] and any("://" in a or a in ("commit", "push") for a in argv[1:]):
        raise Deny("a command whose program name uses shell expansion has a URL, commit, or "
                   "push argument, so it cannot be checked")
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
    elif sub in ("init", "clone"):
        ctx.records.append(("created", ""))
    elif sub in ("commit", "push"):
        if d is None or ctx.git_env:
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


def bare_targets(name, args):
    count, value_opts = BARE_TARGETS.get(name, (0, ()))
    words, rest = [], iter(args)
    for a in rest:
        if a in value_opts:
            next(rest, None)
        elif not a.startswith("-"):
            words.append(a)
    return words[:count]


def strings(value):
    """Every string inside a JSON value, one per line."""
    if isinstance(value, (dict, list)):
        items = value.values() if isinstance(value, dict) else value
        return "\n".join(map(strings, items))
    return value if isinstance(value, str) else ""


def scan(name, args, pre, stdin, ctx):
    if stdin:
        raise Deny("%s may read its targets from stdin, so they cannot be checked" % name)
    file_flags = SCANNER_FILE_FLAGS.get(name, TARGET_FILE_FLAGS)
    hosts, urls = [], []
    for tok in pre:
        hosts += [h for h in (piece_host(p, name, False) for p in values(tok)) if h]
    for k, tok in enumerate(args):
        if "$" in tok or BQ in tok:
            raise Deny("%s has an argument that uses shell expansion, so its target cannot "
                       "be checked" % name)
        flag, eq, value = tok.partition("=")
        if flag in file_flags:
            raise Deny("%s reads targets from a file (%s), so they cannot be checked"
                       % (name, flag))
        hosts += [h for h in (piece_host(p, name, True) for p in values(tok)) if h]
        urls += [h for h in (piece_host(p, name, True) for p in values(tok) if "://" in p) if h]
        if flag in TARGET_FLAGS.get(name, ()) and (eq or k + 1 < len(args)):
            for p in (value if eq else args[k + 1]).split(","):
                host = piece_host(p, name, True)
                if not host:
                    raise Deny("%s has a target whose host cannot be checked" % name)
                urls.append(host)
    for word in bare_targets(name, args):
        host = piece_host(word, name, True)
        if not host:
            raise Deny("%s has a target whose host cannot be checked" % name)
        urls.append(host)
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
    tool_input = payload.get("tool_input")
    if payload["tool_name"].startswith("mcp__"):
        tool = payload["tool_name"]
        change = MCP_CHANGE.search(tool) or (
            MCP_DATABASE.search(tool) and SQL_CHANGE.search(strings(tool_input)))
        return [("ask", tool)] if change else []
    if payload["tool_name"] not in ("Bash", "Monitor", "PowerShell"):
        return []
    if payload["tool_name"] == "Monitor" and isinstance(tool_input, dict) \
            and "command" not in tool_input:
        return []  # it watches a websocket and runs nothing
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or "\0" in command:
        raise Deny("cannot parse hook input: tool_input.command is not a string")
    if payload["tool_name"] == "PowerShell":
        if PS_GUARDED.search(command):
            raise Deny("run git commit, git push, and active scanners with the Bash tool, "
                       "where this hook can check them")
        return [("ask", "this command")] if PS_DB.search(command) else []
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd or "\0" in cwd:
        cwd = None
    ctx = Ctx()
    parse_line(command, cwd, 0, False, ctx)
    # A file the command itself writes, or the commit message, is in no diff yet.
    if any(rec[0] == "commit" for rec in ctx.records):
        ctx.records.append(("text", command))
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
#   text   the command being run
#   leaks  gitleaks JSON report: report its first finding
# Prints "rule<TAB>location" for the first hit, or nothing. Never prints a matched value.
SCAN='
import json
import os
import re
import sys

# scripts/security_scan.py has the same table; a test keeps them equal.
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
# Every match holds a hint. Looking for them first keeps a large commit well inside
# the hook timeout, after which Claude Code would let the command run.
HINTED = tuple((hint.encode(), name, rx) for name, hints, rx in SECRETS for hint in hints)
CHUNK, OVERLAP = 1 << 20, 4096


def rule_for(raw):
    # Without its NUL bytes, UTF-16 text reads as ASCII.
    raw = raw.replace(b"\0", b"")
    text = None
    for hint, name, rx in HINTED:
        if hint in raw:
            text = text or raw.decode("utf-8", "replace")
            if rx.search(text):
                return name
    return None


def scan_diff(raw):
    path, columns = b"?", 0
    for line in raw.split(b"\n"):
        if line.startswith(b"diff --git "):
            path, columns = line.rsplit(b" b/", 1)[-1], 0
        elif line.startswith(b"diff --cc "):
            path, columns = line[10:], 0
        elif not columns and line.startswith(b"+++ "):
            path = line[6:] if line.startswith(b"+++ b/") else line[4:]
        elif line.startswith(b"@@"):
            # One column per parent: "@@" is a normal diff, "@@@" a two-parent merge.
            columns = len(line) - len(line.lstrip(b"@")) - 1
        elif columns and line.startswith(b"+" * columns):
            rule = rule_for(line[columns:])
            if rule:
                return rule, path.decode("utf-8", "replace")
    return None


def scan_files(raw):
    for name in (os.fsdecode(n) for n in raw.split(b"\0") if n):
        if os.path.islink(name):
            continue  # git stores the link, not what it points at
        try:
            with open(name, "rb") as fh:
                tail = b""
                for chunk in iter(lambda: fh.read(CHUNK), b""):
                    rule = rule_for(tail + chunk)
                    if rule:
                        return rule, name
                    tail = chunk[-OVERLAP:]
        except OSError:
            continue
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
        hit = scan_diff(raw)
    elif mode == "files":
        hit = scan_files(raw)
    elif mode == "text":
        rule = rule_for(raw)
        hit = (rule, "the command itself") if rule else None
    elif mode == "leaks":
        hit = scan_leaks(raw)
    else:
        raise SystemExit("unknown mode")
    if hit:
        rule, where = (re.sub(r"[\t\r\n]", " ", str(v)) for v in hit)
        sys.stdout.buffer.write(("%s\t%s\n" % (rule, where)).encode("utf-8", "replace"))


main()
'

deny() { decide deny "$1"; }

# decide DECISION REASON: print the PreToolUse decision (deny or ask) and stop with exit 0.
decide() {
  local reason="$PREFIX$2"
  if [[ -z "$PY" ]]; then
    printf 'error: %s\n' "$reason" >&2
    exit 2
  fi
  GUARD_DECISION="$1" GUARD_REASON="$reason" "$PY" -I -c '
import json, os, sys
decision = {"hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": os.environ["GUARD_DECISION"],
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
    .env.example|.env.sample|.env.template|example.env|sample.env|template.env) rc=1 ;;
    .env.*|*.env|*.pem|*.key) rc=0 ;;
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
      deny "$2 would add $name, a file that must stay out of git (.env, .env.*, *.env, *.pem, *.key). Files like this often hold passwords. Add it to .gitignore"
    fi
  done < "$1"
}

report_hit() {
  local rule where
  [[ -n "$2" ]] || return 0
  IFS=$'\t' read -r rule where <<< "$2"
  deny "$1 would add a value matching secret rule $rule in $where (value not shown). Anyone who can see the repo could use it. Move it to an env file that git ignores, and replace the key if it was ever shared"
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
    (( created == 0 )) \
      || deny "$label runs in a repo this command creates, so it cannot be checked; run git init or git clone first"
    return 0
  fi
  # git commit and git add reach files outside a subdirectory they run in, but
  # ls-files, and diff with diff.relative set, list only what is under it.
  dir="$(git -C "$dir" rev-parse --show-toplevel 2> /dev/null)" \
    || deny "git failed while checking $label for secrets, so it is blocked"
  ensure_tmp
  : > "$tmp/names"
  : > "$tmp/diff"
  # --text and --no-textconv: a .gitattributes line must not hide a file.
  # --cc: a merge commit has its own changes, which git log leaves out.
  local patch=(--no-color --no-ext-diff --no-textconv --text -U0)
  case "$kind" in
    commit)
      git_to "$tmp/names" "$dir" "$label" diff --cached --name-only -z --diff-filter=ACMRT
      git_to "$tmp/names" "$dir" "$label" diff --name-only -z --diff-filter=ACMRT
      git_to "$tmp/diff" "$dir" "$label" diff --cached "${patch[@]}"
      git_to "$tmp/diff" "$dir" "$label" diff "${patch[@]}"
      ;;
    push)
      git_to "$tmp/names" "$dir" "$label" log --cc --name-only -z --format= --diff-filter=ACMRT \
        HEAD --branches --tags --not --remotes
      git_to "$tmp/diff" "$dir" "$label" log --cc -p --format= "${patch[@]}" \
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

# check_text COMMAND: no secret in the text of a command that commits.
check_text() {
  local hit
  hit="$("$PY" -I -c "$SCAN" text <<< "$1")" \
    || deny "the secret scan failed while checking the command, so it is blocked"
  report_hit "git commit" "$hit"
}

# read_guard_config CONFIG: print the staging host, then one production entry per line.
# Runs in a subshell, so die only ends the subshell.
# shellcheck disable=SC2154  # parsed_host and prod_entries are set by common.sh
read_guard_config() {
  load_staging_config "$1"
  printf '%s\n' "$parsed_host" ${prod_entries[@]+"${prod_entries[@]}"}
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

ask=""
i=0
last=$(( ${#records[@]} - 1 ))
while (( i < last )); do
  kind="${records[i]}"
  value="${records[i+1]}"
  i=$(( i + 2 ))
  case "$kind" in
    deny) deny "$value" ;;
    commit|push|untracked) check_git "$kind" "$value" ;;
    created) created=1 ;;
    text) check_text "$value" ;;
    scan) scanner="$value"; load_guard ;;
    host) check_host "$value" ;;
    urlhost) check_url_host "$value" ;;
    ask) ask="$value" ;;
    *) deny "unknown parser record: $kind" ;;
  esac
done
# Last, so that a deny for any other part of the command wins.
if [[ -n "$ask" ]]; then
  decide ask "This command can delete or change data in a live database, or change who can reach it: $ask. There may be no undo. Approve only if you know which database it targets and you have a backup"
fi
exit 0
