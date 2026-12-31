#!/usr/bin/env python3
"""Pre-deployment security gate (revised configuration, policy v2).

Runs Bandit and the FinTech rule pack v2 on the given paths, optionally merges
Semgrep JSON and CodeQL SARIF produced by earlier CI steps, applies the FinTech
severity policy v2, prints blocking findings with remediation hints and exits
with status 1 if any finding survives (merge blocked), 0 otherwise.

The gate fails closed: a file that cannot be read or parsed is itself a blocking
finding (gate:unscannable-file), and exit status 2 means the gate could not run
(missing path, Bandit failure, unreadable Semgrep/CodeQL report).

  python gate.py PATH [PATH ...] [--semgrep semgrep.json] [--codeql codeql.sarif]
                 [--allow allowlist.txt] [--json report.json]
"""
import argparse, json, os, re, subprocess, sys, tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fintech_checks_v2 as ft  # noqa: E402

SEV = {"LOW": 1, "INFO": 1, "MEDIUM": 2, "WARNING": 2, "HIGH": 3, "ERROR": 3}
FIN_CRITICAL = {330, 338, 259, 798, 321, 327, 328, 532, 295}
INJECTION = {77, 78, 89, 94, 502, 918}


class GateError(Exception):
    """The gate could not do its job; reported on stderr with exit status 2."""


def unscannable(path, line, reason):
    return dict(tool="gate", rule="unscannable-file", file=path, line=line or 0, cwe=[], sev=3, conf=3,
                message=f"File could not be analysed: {reason}",
                remediation="Fix the syntax or declare the source encoding so that the file can be scanned.")


def keep(f):
    """FinTech severity policy v2."""
    if f["tool"] in ("fintech", "gate"):
        return True
    protected = set(f["cwe"]) & (FIN_CRITICAL | INJECTION)
    if f["tool"] == "semgrep":
        return f["sev"] >= 2 or bool(protected)
    return (f["sev"] >= 2 and f["conf"] >= 2) or bool(protected)


def python_files(paths):
    """Same file selection as fintech_checks_v2.scan, but unreadable directories are errors."""
    def fail(e):
        raise GateError(f"cannot read directory {e.filename}: {e.strerror}")
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, fs in os.walk(p, onerror=fail):
                files += [os.path.join(root, f) for f in fs if f.endswith(".py")]
        elif os.path.exists(p):
            files.append(p)
        else:
            raise GateError(f"path does not exist: {p}")
    return sorted(files)


def fintech(paths):
    """Run the frozen rule pack file by file.

    fintech_checks_v2.scan skips files with syntax errors and assumes the locale
    encoding, so files are decoded here the way Python does (PEP 263 cookie, BOM).
    """
    out = []
    for path in python_files(paths):
        try:
            with tokenize.open(path) as fh:
                found = ft.Checker(path, fh.read()).run()
        except (SyntaxError, ValueError, OSError, RecursionError, MemoryError) as e:
            out.append(unscannable(path, getattr(e, "lineno", 0), f"{type(e).__name__}: {e}"))
            continue
        out += [dict(tool="fintech", rule=f["rule"], file=f["file"], line=f["line"], cwe=f["cwe"],
                     sev=SEV[f["severity"]], conf=3, message=f["message"], remediation=f["remediation"])
                for f in found]
    return out


def bandit(paths):
    try:
        p = subprocess.run(["bandit", "-r", *paths, "-f", "json", "-q"], capture_output=True, text=True)
    except FileNotFoundError:
        raise GateError("bandit is not installed or not on PATH (pip install bandit==1.9.4)") from None
    try:
        report = json.loads(p.stdout)
        results, errors = report["results"], report["errors"]
    except (ValueError, KeyError, TypeError):
        raise GateError(f"bandit produced no usable report (exit {p.returncode}): {p.stderr.strip()[-500:]}") from None
    if p.returncode not in (0, 1):
        raise GateError(f"bandit failed (exit {p.returncode}): {p.stderr.strip()[-500:]}")
    return [dict(tool="bandit", rule=r["test_id"], file=r["filename"], line=r["line_number"],
                 cwe=[r.get("issue_cwe", {}).get("id", 0)], sev=SEV[r["issue_severity"]],
                 conf=SEV[r["issue_confidence"]], message=r["issue_text"],
                 remediation=r.get("more_info", "")) for r in results] + \
           [unscannable(e["filename"], 0, f"bandit: {e['reason']}") for e in errors]


def load_report(loader, path):
    try:
        return loader(path)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as e:
        raise GateError(f"cannot read {loader.__name__} report {path}: {type(e).__name__}: {e}") from None


def semgrep(path):
    out = []
    for r in json.load(open(path, encoding="utf-8")).get("results", []):
        meta = r["extra"].get("metadata", {})
        cwe = [int(x) for x in re.findall(r"CWE-(\d+)", json.dumps(meta.get("cwe", "")))]
        out.append(dict(tool="semgrep", rule=r["check_id"].split(".")[-1], file=r["path"], line=r["start"]["line"],
                        cwe=cwe, sev=SEV.get(r["extra"].get("severity", "INFO"), 1), conf=2,
                        message=r["extra"].get("message", ""), remediation=""))
    return out


def codeql(path):
    d = json.load(open(path, encoding="utf-8"))
    out = []
    for run in d["runs"]:
        rules = {}
        for comp in [run["tool"]["driver"]] + run["tool"].get("extensions", []):
            for r in comp.get("rules", []):
                rules[r["id"]] = r
        for res in run["results"]:
            props = rules.get(res["ruleId"], {}).get("properties", {})
            cwe = [int(t.split("cwe-")[1]) for t in props.get("tags", []) if "cwe-" in t]
            ss = float(props.get("security-severity", 0) or 0)
            loc = res["locations"][0]["physicalLocation"]
            out.append(dict(tool="codeql", rule=res["ruleId"], file=loc["artifactLocation"]["uri"],
                            line=loc["region"]["startLine"], cwe=cwe, sev=3 if ss >= 7 else 2 if ss >= 4 else 1,
                            conf={"very-high": 3, "high": 3, "medium": 2, "low": 1}.get(props.get("precision"), 2),
                            message=res["message"]["text"], remediation=""))
    return out


def run():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--semgrep")
    ap.add_argument("--codeql")
    ap.add_argument("--allow", help="file of 'path:line:rule' entries accepted by a reviewer")
    ap.add_argument("--json", help="write the full report here")
    a = ap.parse_args()

    findings = fintech(a.paths)
    reported = {os.path.normpath(f["file"]) for f in findings if f["tool"] == "gate"}
    # Bandit usually fails on the same files: report each unscannable file once.
    findings = [f for f in bandit(a.paths)
                if f["tool"] != "gate" or os.path.normpath(f["file"]) not in reported] + findings
    if a.semgrep:
        findings += load_report(semgrep, a.semgrep)
    if a.codeql:
        findings += load_report(codeql, a.codeql)

    scope = [os.path.normpath(p) for p in a.paths]

    def in_scope(f):
        fp = os.path.normpath(f["file"])
        return any(fp == s or fp.startswith(s + os.sep) or fp.endswith(os.sep + s) or s.endswith(os.sep + fp)
                   or (os.path.isdir(s) and not os.path.isabs(fp) and os.path.exists(os.path.join(s, fp)))
                   for s in scope)
    findings = [f for f in findings if in_scope(f)]

    allow = set()
    if a.allow and os.path.exists(a.allow):
        allow = {l.strip() for l in open(a.allow, encoding="utf-8") if l.strip() and not l.startswith("#")}
    blocking, seen = [], set()
    for f in sorted(findings, key=lambda f: (f["file"], f["line"], -f["sev"])):
        key = (os.path.normpath(f["file"]), f["line"], tuple(sorted(f["cwe"])))
        if not keep(f) or key in seen or f"{f['file']}:{f['line']}:{f['rule']}" in allow:
            continue
        seen.add(key)
        blocking.append(f)

    for f in blocking:
        cwe = ",".join(f"CWE-{c}" for c in f["cwe"]) or "-"
        print(f"BLOCK {f['file']}:{f['line']} [{f['tool']}:{f['rule']}] {cwe} {f['message']}")
        if f["remediation"]:
            print(f"      fix: {f['remediation']}")
    print(f"gate: {len(blocking)} blocking finding(s) from {len(findings)} raw finding(s)")
    if a.json:
        json.dump(dict(blocking=blocking, raw=len(findings)), open(a.json, "w", encoding="utf-8"), indent=1)
    sys.exit(1 if blocking else 0)


def main():
    try:
        run()
    except GateError as e:
        print(f"gate: ERROR {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
