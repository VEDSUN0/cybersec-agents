"""Firebase checks for scripts/security_scan.py. Standard library only.

check_files(root, files, configs) reads every *.rules file, Realtime Database
rules file, and firebase.json among those files, plus the rules files that such
a firebase.json names, and returns findings and errors. An error names a file
that could not be read: a rules file that was not checked must not look like a
clean one.

This finds rules that are open by construction. It cannot tell whether a
condition is correct; the database-auditor agent reviews that.
"""

import json
import os
import re

WRITES = frozenset(("write", "create", "update", "delete"))
TOKEN_RE = re.compile(
    r"\bmatch\s+(?P<path>/\S*)\s*\{"
    r"|\bfunction\s+(?P<function>\w+)\s*\([^)]*\)\s*\{"
    r"|\ballow\s+(?P<methods>[a-z]+(?:\s*,\s*[a-z]+)*)\s*(?::\s*if\b(?P<cond>[^;]*))?;"
    r"|(?P<open>\{)|(?P<close>\})")
RETURN_RE = re.compile(r"[^{}]*?\breturn\b([^;{}]*)")
ALLOW_RE = re.compile(r"(?<![\w.])allow\s+[a-z]")
EXPIRY_RE = re.compile(r"^(?:request\.time|now)<|>=?(?:request\.time|now)$")
SIGNED_IN_RE = re.compile(r"^(?:request\.)?auth(?:(?:\.uid)?!=null|\.uid!=(?:\"\"|''))$"
                          r"|^(?:null!=(?:request\.)?auth(?:\.uid)?|(?:\"\"|'')!=(?:request\.)?auth\.uid)$")
LITERALS_RE = re.compile(r"^(\d+|true|false|null)([!=]=)(\d+|true|false|null)$")
# How many people a condition lets in, fewest first. "unknown" needs a human.
KINDS = ("never", "unknown", "signed-in", "expiring", "open")
NEGATED = {"never": "open", "open": "never"}
SITE_WIDE = frozenset(("**", "/**", "**/*", "/**/*", ".*", "/.*", "^.*$", "^/.*$"))
# Comments, or strings (kept, so that // inside a string is not a comment).
COMMENT_RE = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*.*?\*/", re.S)
RTDB_KEY_RE = re.compile(r"\"(\.(?:read|write))\"\s*:")
RTDB_TAGGED_RE = re.compile(r"(\.(?:read|write))(?:@(\d{1,9}))?")


class CheckError(Exception):
    pass


def strip_comments(text):
    def blank(match):
        token = match.group(0)
        return token if token[0] in "\"'" else re.sub(r"[^\n]", " ", token)
    return COMMENT_RE.sub(blank, text)


def mask_strings(text):
    """Blank what is inside strings, so it is not read as syntax. "" stays empty."""
    def blank(match):
        token = match.group(0)
        return token if token[0] == "/" else token[0] + "_" * (len(token) - 2) + token[0]
    return COMMENT_RE.sub(blank, text)


def split_outside_parens(text, operator):
    parts, depth, start = [], 0, 0
    for match in re.finditer(r"[(\[]|[)\]]|" + re.escape(operator), text):
        if match.group(0) == operator:
            if depth == 0:
                parts.append(text[start:match.start()])
                start = match.end()
        else:
            depth += 1 if match.group(0) in "([" else -1
    return parts + [text[start:]]


def called(flat):
    """The function name if flat is one whole call, such as ok(id), else None."""
    match = re.match(r"\w+(?=\()", flat)
    depth = 0
    for index in range(match.end(), len(flat)) if match else ():
        depth += {"(": 1, ")": -1}.get(flat[index], 0)
        if depth == 0:
            return match.group(0) if index == len(flat) - 1 else None
    return None


def openness(cond, call=lambda name: "unknown"):
    """Which of KINDS a condition is. call(name): the same for a function's result."""
    flat = re.sub(r"\s+", "", mask_strings(cond))
    return evaluate(flat.replace("!==", "!=").replace("===", "=="), call)


def evaluate(flat, call):
    if len(split_outside_parens(flat, "?")) > 1:
        return "unknown"
    for operator, pick in (("||", max), ("&&", min)):
        parts = split_outside_parens(flat, operator)
        if len(parts) > 1:
            return pick((evaluate(part, call) for part in parts), key=KINDS.index)
    if flat.startswith("!"):
        return NEGATED.get(evaluate(flat[1:], call), "unknown")
    if flat.startswith("(") and flat.endswith(")"):
        return evaluate(flat[1:-1], call)
    if called(flat):
        return call(called(flat))
    literals = LITERALS_RE.match(flat)
    if literals:
        left, operator, right = literals.groups()
        return "open" if (left == right) == (operator == "==") else "never"
    if flat in ("true", "false"):
        return "open" if flat == "true" else "never"
    if EXPIRY_RE.search(flat):
        return "expiring"
    return "signed-in" if SIGNED_IN_RE.match(flat) else "unknown"


def finding(rule, severity, path, line, message):
    return {"rule": rule, "severity": severity, "path": path, "line": line, "message": message}


def judge(kind, writes, broad, path, line, where):
    """Turn one rule into a finding, or None. broad: it covers the whole database."""
    who = "write" if writes else "read"
    if kind in ("open", "expiring"):
        # A public read of one collection can be intended, so it does not fail CI.
        if writes:
            severity = "CRITICAL"
        else:
            severity = "HIGH" if broad else "MEDIUM"
        note = " until the date in the rule" if kind == "expiring" else ""
        return finding("public-" + who, severity, path, line,
                       "anyone on the internet can %s %s%s" % (who, where, note))
    if kind == "signed-in":
        return finding("any-user-" + who, "HIGH" if broad and writes else "MEDIUM", path, line,
                       "any signed-in user can %s %s; no ownership check" % (who, where))
    return None


def check_rules(text, path):
    text = mask_strings(strip_comments(text))
    if not re.search(r"\bservice\s+(?:cloud\.firestore|firebase\.storage)\b", text):
        return []
    # stack: (path, offset) of each open block. A function is visible in the block that
    # defines it and below, even before its definition, so conditions wait for the end.
    stack, functions, allows, kinds = [], {}, [], {}
    for token in TOKEN_RE.finditer(text):
        if token.group("path"):
            stack.append((token.group("path"), token.start()))
        elif token.group("function"):
            body = RETURN_RE.match(text, token.end())
            functions[tuple(stack), token.group("function")] = body.group(1) if body else ""
            stack.append(("", token.start()))
        elif token.group("open"):
            stack.append(("", token.start()))
        elif token.group("close"):
            if not stack:
                raise CheckError("%s: unbalanced braces" % path)
            stack.pop()
        else:
            allows.append((token, tuple(stack)))
    if stack:
        raise CheckError("%s: unbalanced braces" % path)

    def resolve(cond, scope):
        def call(name):
            for size in range(len(scope), -1, -1):
                key = scope[:size], name
                if key in functions:
                    if key not in kinds:
                        kinds[key] = resolve(functions[key], key[0])
                    return kinds[key]
            return "unknown"
        return openness(cond, call)

    out = []
    for token, scope in allows:
        methods = set(re.split(r"\s*,\s*", token.group("methods")))
        cond = token.group("cond")
        kind = "open" if cond is None else resolve(cond, scope)
        where = "".join(part for part, _ in scope) or "/"
        # /databases/{db}/documents/{x=**} or /b/{bucket}/o/{x=**}
        broad = bool(re.search(r"/(?:documents|o)/\{\w+=\*\*\}$", where))
        line = text.count("\n", 0, token.start()) + 1
        for writes in (True, False):
            if (methods & WRITES) if writes else (methods - WRITES):
                item = judge(kind, writes, broad, path, line, where)
                if item:
                    out.append(item)
    if len(allows) != len(ALLOW_RE.findall(text)):
        raise CheckError("%s: an allow rule could not be read; is a semicolon missing?" % path)
    return out


def parse_json(text, path):
    try:
        return json.loads(strip_comments(text))
    except ValueError:
        raise CheckError("%s: not valid JSON" % path)


def check_rtdb(text, path):
    clean = strip_comments(text)
    # Tag each key with its offset: json does not keep it, and drops a repeated key.
    data = parse_json(RTDB_KEY_RE.sub(lambda m: '"%s@%d":' % (m.group(1), m.start()), clean), path)
    if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
        raise CheckError("%s: no rules object" % path)
    out = []

    def visit(node, where):
        for key, value in node.items():
            tagged = RTDB_TAGGED_RE.fullmatch(key)
            if tagged:
                name, offset = tagged.groups()
                line = clean.count("\n", 0, int(offset)) + 1 if offset else 0
                cond = value if isinstance(value, str) else json.dumps(value)
                item = judge(openness(cond), name == ".write", where == "/", path, line, where)
                if item:
                    out.append(item)
            elif isinstance(value, dict):
                visit(value, where.rstrip("/") + "/" + key)

    visit(data["rules"], "/")
    return out


def as_objects(value):
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, dict)]


def check_hosting(config, path):
    out = []
    for site in as_objects(config.get("hosting")):
        headers = {}
        for entry in as_objects(site.get("headers")):
            if str(entry.get("source", entry.get("regex"))) not in SITE_WIDE:
                continue
            for header in as_objects(entry.get("headers")):
                headers[str(header.get("key", "")).lower()] = str(header.get("value", "")).lower()
        csp = headers.get("content-security-policy", "")
        missing = [name for name in ("content-security-policy", "x-content-type-options")
                   if name not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" not in csp:
            missing.append("x-frame-options (or CSP frame-ancestors)")
        if missing:
            out.append(finding("hosting-headers", "LOW", path, 1,
                               "Firebase Hosting does not set for every page: " + ", ".join(missing)))
        if os.path.normpath(str(site.get("public", "public"))) == ".":
            out.append(finding("hosting-public-root", "HIGH", path, 1,
                               "Firebase Hosting publishes the whole project directory"))
    return out


def read(full, path):
    try:
        with open(full, encoding="utf-8-sig") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckError("%s: %s" % (path, type(exc).__name__))


def check_config(text, path):
    """Return the findings in a firebase.json, and {rules file it names: its check}."""
    config = parse_json(text, path)
    if not isinstance(config, dict):
        raise CheckError("%s: expected an object" % path)
    named = {}
    for key, check in (("firestore", check_rules), ("storage", check_rules), ("database", check_rtdb)):
        for entry in as_objects(config.get(key)):
            if entry.get("rules"):
                rules = os.path.normpath(os.path.join(os.path.dirname(path), str(entry["rules"])))
                named[rules.replace(os.sep, "/")] = check
    return check_hosting(config, path), named


def locate(root, path, config):
    """The full path of a rules file that a firebase.json names."""
    try:
        full = os.path.realpath(os.path.join(root, path))
    except ValueError:  # a NUL, or text that cannot be a file name
        raise CheckError("%s: names a rules file with an invalid path" % config)
    if not full.startswith(os.path.join(os.path.realpath(root), "")):
        raise CheckError("%s: names a rules file outside the project: %s" % (config, path))
    if not os.path.isfile(full):
        raise CheckError("%s: names a rules file that does not exist: %s" % (config, path))
    return full


def check_files(root, files, configs):
    """files: {path relative to root, with /: full path}, the files to check.
    configs: the same for every firebase.json in the project. One that is not in
    files only tells what kind of rules a file in files holds.
    Returns (findings, errors)."""
    out, errors = [], []

    def attempt(step, *args):
        try:
            return step(*args)
        except CheckError as exc:
            errors.append(str(exc))
        except RecursionError:
            errors.append("%s: nested too deep to check" % args[-1])
        return None

    checks = {}
    for path in files:
        if path.rsplit("/", 1)[-1] == "database.rules.json":
            checks[path] = check_rtdb
        elif path.endswith(".rules"):
            checks[path] = check_rules
    targets = dict(files)
    for path in sorted(configs):
        result = attempt(lambda p: check_config(read(configs[p], p), p), path)
        if result is None:
            continue
        found, named = result
        checks.update(named)
        if path in files:
            out += found
            for rules in sorted(set(named) - set(targets)):
                full = attempt(locate, root, rules, path)
                if full:
                    targets[rules] = full
    for path in sorted(set(checks) & set(targets)):
        out += attempt(lambda p: checks[p](read(targets[p], p), p), path) or []
    return out, errors
