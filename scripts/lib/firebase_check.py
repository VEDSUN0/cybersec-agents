"""Firebase checks for scripts/security_scan.py. Standard library only.

check_files({relative path: full path}) reads every *.rules file, Realtime
Database rules file, and firebase.json among those files and returns findings
and errors. An error names a file that could not be parsed: a rules file that
was not checked must not look like a clean one.

This finds rules that are open by construction. It cannot tell whether a
condition is correct; the database-auditor agent reviews that.
"""

import json
import os
import re

WRITES = frozenset(("write", "create", "update", "delete"))
TOKEN_RE = re.compile(
    r"\bmatch\s+(?P<path>/\S*)\s*\{"
    r"|\ballow\s+(?P<methods>[a-z]+(?:\s*,\s*[a-z]+)*)\s*(?::\s*if\b(?P<cond>[^;]*))?;"
    r"|(?P<open>\{)|(?P<close>\})")
ALLOW_RE = re.compile(r"(?<![\w.])allow\s+[a-z]")
EXPIRY_RE = re.compile(r"^(?:request\.time|now)<[^&|]*$")
SIGNED_IN = frozenset(("request.auth!=null", "request.auth.uid!=null", "auth!=null",
                       "auth.uid!=null"))
# Comments, or strings (kept, so that // inside a string is not a comment).
COMMENT_RE = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*.*?\*/", re.S)
RTDB_KEY_RE = re.compile(r"\"\.(?:read|write)\"\s*:")


class CheckError(Exception):
    pass


def strip_comments(text):
    def blank(match):
        token = match.group(0)
        return token if token[0] in "\"'" else re.sub(r"[^\n]", " ", token)
    return COMMENT_RE.sub(blank, text)


def openness(cond):
    """open, expiring, signed-in, or None for a condition that needs a human."""
    flat = re.sub(r"\s+", "", cond).strip("()")
    if flat == "true":
        return "open"
    if EXPIRY_RE.match(flat):
        return "expiring"
    return "signed-in" if flat in SIGNED_IN else None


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
    text = strip_comments(text)
    if not re.search(r"\bservice\s+(?:cloud\.firestore|firebase\.storage)\b", text):
        return []
    out, stack, allows = [], [], 0
    for token in TOKEN_RE.finditer(text):
        if token.group("path"):
            stack.append(token.group("path"))
        elif token.group("open"):
            stack.append("")
        elif token.group("close"):
            if not stack:
                raise CheckError("%s: unbalanced braces" % path)
            stack.pop()
        else:
            allows += 1
            methods = set(re.split(r"\s*,\s*", token.group("methods")))
            cond = token.group("cond")
            kind = "open" if cond is None else openness(cond)
            where = "".join(stack) or "/"
            # /databases/{db}/documents/{x=**} or /b/{bucket}/o/{x=**}
            broad = bool(re.search(r"/(?:documents|o)/\{\w+=\*\*\}$", where))
            line = text.count("\n", 0, token.start()) + 1
            for writes in (True, False):
                if (methods & WRITES) if writes else (methods - WRITES):
                    item = judge(kind, writes, broad, path, line, where)
                    if item:
                        out.append(item)
    if stack:
        raise CheckError("%s: unbalanced braces" % path)
    if allows != len(ALLOW_RE.findall(text)):
        raise CheckError("%s: an allow rule could not be read; is a semicolon missing?" % path)
    return out


def parse_json(text, path):
    try:
        return json.loads(strip_comments(text))
    except ValueError:
        raise CheckError("%s: not valid JSON" % path)


def check_rtdb(text, path):
    data = parse_json(text, path)
    if not isinstance(data, dict) or not isinstance(data.get("rules"), dict):
        raise CheckError("%s: no rules object" % path)
    clean = strip_comments(text)
    # json keeps key order, so the nth .read/.write met below is the nth in the text.
    lines = iter([clean.count("\n", 0, m.start()) + 1 for m in RTDB_KEY_RE.finditer(clean)])
    out = []

    def visit(node, where):
        for key, value in node.items():
            if key in (".read", ".write"):
                line = next(lines, 0)
                cond = value if isinstance(value, str) else json.dumps(value)
                item = judge(openness(cond), key == ".write", where == "/", path, line, where)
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
            for header in as_objects(entry.get("headers")):
                headers[str(header.get("key", "")).lower()] = str(header.get("value", "")).lower()
        csp = headers.get("content-security-policy", "")
        missing = [name for name in ("content-security-policy", "x-content-type-options")
                   if name not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" not in csp:
            missing.append("x-frame-options (or CSP frame-ancestors)")
        if missing:
            out.append(finding("hosting-headers", "LOW", path, 1,
                               "Firebase Hosting does not set: " + ", ".join(missing)))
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
    """Return the findings in a firebase.json, and the database rules files it names."""
    config = parse_json(text, path)
    if not isinstance(config, dict):
        raise CheckError("%s: expected an object" % path)
    named = set()
    for entry in as_objects(config.get("database")):
        rules = os.path.normpath(os.path.join(os.path.dirname(path), str(entry.get("rules", ""))))
        named.add(rules.replace(os.sep, "/"))
    return check_hosting(config, path), named


def check_files(files):
    """files: {path relative to the project, with /: full path}. Returns (findings, errors)."""
    out, errors = [], []
    rtdb = {p for p in files if p.rsplit("/", 1)[-1] == "database.rules.json"}
    for path in sorted(files):
        if path.rsplit("/", 1)[-1] == "firebase.json":
            try:
                found, named = check_config(read(files[path], path), path)
                out += found
                rtdb |= named
            except CheckError as exc:
                errors.append(str(exc))
    for path in sorted(files):
        check = check_rtdb if path in rtdb else check_rules if path.endswith(".rules") else None
        if check:
            try:
                out += check(read(files[path], path), path)
            except CheckError as exc:
                errors.append(str(exc))
    return out, errors
