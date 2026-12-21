"""Parse scanner reports and write summary.json for scripts/run-scans.sh.

Standard library only. Run with python -I.

  summarize.py import SCANNER RAW_REPORT FINAL_REPORT
      Parse RAW_REPORT, drop secret-bearing fields, write FINAL_REPORT
      atomically, and print "CRITICAL HIGH MEDIUM LOW" counts on one line.
      Exits 1 when the report cannot be parsed.

  summarize.py summary OUT MODE STARTED_AT FAIL_ON [ID STATUS REASON REPORT C H M L]...
      Write summary.json to OUT and print the run's exit code.
"""

import json
import os
import sys

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
STATUSES = ("passed", "findings", "skipped", "error")

# Scanner severity -> report severity. None means "not counted".
SEMGREP_SEVERITY = {
    "ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW",
    "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW",
}
TRIVY_SEVERITY = {
    "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW",
    "UNKNOWN": "LOW",
}
NUCLEI_SEVERITY = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
    "unknown": "LOW", "info": None,
}
ZAP_RISKCODE = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": None}

# semgrep copies matched source into these fields (fix is a rewrite of it). A matched secret would
# land in the report, so they are removed before the report is saved.
SEMGREP_SECRET_FIELDS = ("lines", "metavars", "dataflow_trace", "fix")

# nuclei and ZAP copy HTTP traffic into these fields. run-scans.sh asks nuclei
# to omit them; they are dropped here too in case a version ignores the flag.
NUCLEI_SECRET_FIELDS = ("request", "response", "curl-command", "extracted-results")
ZAP_SECRET_FIELDS = ("evidence", "otherinfo")
# trivy copies source lines into these, and masks only secrets its own rules match.
TRIVY_SECRET_FIELDS = ("Code", "Match")


class ReportError(Exception):
    pass


def severity(table, value):
    if value not in table:
        raise ReportError("unknown severity: %r" % (value,))
    return table[value]


def as_list(value):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ReportError("expected a list")
    return value


def count_gitleaks(data):
    return ["HIGH" for _ in as_list(data)]


def count_semgrep(data):
    if not isinstance(data, dict):
        raise ReportError("expected an object")
    out = []
    for result in as_list(data.get("results")):
        extra = result.get("extra") or {}
        for field in SEMGREP_SECRET_FIELDS:
            extra.pop(field, None)
        out.append(severity(SEMGREP_SEVERITY, extra.get("severity")))
    return out


def count_trivy(data):
    if not isinstance(data, dict):
        raise ReportError("expected an object")
    out = []
    for result in as_list(data.get("Results")):
        for kind in ("Vulnerabilities", "Misconfigurations", "Secrets"):
            for item in as_list(result.get(kind)):
                for field in TRIVY_SECRET_FIELDS:
                    item.pop(field, None)
                cause = item.get("CauseMetadata")
                if isinstance(cause, dict):
                    cause.pop("Code", None)
                if item.get("Status") == "PASS":
                    continue
                out.append(severity(TRIVY_SEVERITY, item.get("Severity")))
    return out


def count_nuclei(lines):
    out = []
    for record in lines:
        if not isinstance(record, dict):
            raise ReportError("expected an object per line")
        for field in NUCLEI_SECRET_FIELDS:
            record.pop(field, None)
        out.append(severity(NUCLEI_SEVERITY, (record.get("info") or {}).get("severity")))
    return out


def count_zap(data):
    if not isinstance(data, dict):
        raise ReportError("expected an object")
    out = []
    for site in as_list(data.get("site")):
        for alert in as_list(site.get("alerts")):
            for field in ZAP_SECRET_FIELDS:
                alert.pop(field, None)
            for instance in as_list(alert.get("instances")):
                for field in ZAP_SECRET_FIELDS:
                    instance.pop(field, None)
            out.append(severity(ZAP_RISKCODE, str(alert.get("riskcode"))))
    return out


COUNTERS = {
    "gitleaks": count_gitleaks,
    "semgrep": count_semgrep,
    "trivy": count_trivy,
    "nuclei": count_nuclei,
    "zap": count_zap,
}


def load(scanner, path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if scanner == "nuclei":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return json.loads(text)


def write_atomic(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(tmp, path)


def import_report(scanner, raw_path, final_path):
    data = load(scanner, raw_path)
    levels = COUNTERS[scanner](data)
    if scanner == "nuclei":
        text = "".join(json.dumps(record) + "\n" for record in data)
    else:
        text = json.dumps(data, indent=2) + "\n"
    write_atomic(final_path, text)
    print(" ".join(str(levels.count(level)) for level in LEVELS))


def write_summary(out, mode, started_at, fail_on, rows):
    if fail_on not in LEVELS or len(rows) % 8 != 0:
        raise ReportError("bad summary arguments")
    threshold = LEVELS[: LEVELS.index(fail_on) + 1]
    totals = dict.fromkeys(LEVELS, 0)
    scanners = {}
    failed = False
    for i in range(0, len(rows), 8):
        scanner, status, reason, report = rows[i : i + 4]
        if status not in STATUSES:
            raise ReportError("bad status: %r" % (status,))
        counts = dict(zip(LEVELS, (int(n) for n in rows[i + 4 : i + 8])))
        for level in LEVELS:
            totals[level] += counts[level]
        failed = failed or status == "error"
        scanners[scanner] = {
            "status": status,
            "reason": reason,
            "report": report or None,
            "counts": counts,
        }
    failed = failed or any(totals[level] for level in threshold)
    exit_code = 1 if failed else 0
    summary = {
        "schema_version": 1,
        "mode": mode,
        "started_at": started_at,
        "fail_on": fail_on,
        "totals": totals,
        "scanners": scanners,
        "exit_code": exit_code,
    }
    write_atomic(out, json.dumps(summary, indent=2) + "\n")
    print(exit_code)


def main(argv):
    try:
        if len(argv) == 4 and argv[0] == "import" and argv[1] in COUNTERS:
            import_report(argv[1], argv[2], argv[3])
        elif len(argv) >= 5 and argv[0] == "summary":
            write_summary(argv[1], argv[2], argv[3], argv[4], argv[5:])
        else:
            print("usage: see the docstring of summarize.py", file=sys.stderr)
            return 2
    except (OSError, ValueError, AttributeError, TypeError, ReportError) as exc:
        print("error: %s" % (exc,), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
