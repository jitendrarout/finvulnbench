"""Revision evaluation (camera-ready): adds CodeQL, rule pack v2, severity policy v2,
MCC, strict (CWE-agnostic) scoring, per-class outcome matrices and a second held-out
application (OWASP crAPI workshop service).

Original (frozen) artefacts are read from raw_repro/ (byte-identical re-run of the
accepted paper's scans); new scans are read from raw_rev/ and cq/.
"""
import json, math, os, re
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
SEV = {"LOW": 1, "INFO": 1, "MEDIUM": 2, "WARNING": 2, "HIGH": 3, "ERROR": 3}
CRAPI_ROOT = "ext/crAPI/services/workshop/"

FIN_CRITICAL = {330, 338, 259, 798, 321, 327, 328, 532, 295}       # policy v1 (paper)
INJECTION = {77, 78, 89, 94, 502, 918}                               # added in policy v2


def rel(path, tag):
    if tag == "crapi":
        return path.split("workshop/", 1)[1]
    return os.path.basename(path)


def cwes_from(meta):
    if meta is None:
        return []
    if isinstance(meta, int):
        return [meta]
    if isinstance(meta, dict):
        return [int(meta.get("id", 0))]
    if isinstance(meta, str):
        meta = [meta]
    out = []
    for m in meta:
        out += [int(x) for x in re.findall(r"CWE-(\d+)", str(m), re.I)]
    return out


def load_codeql(tag):
    p = f"{HERE}/cq/codeql_{tag}.sarif"
    d = json.load(open(p, encoding="utf-8"))
    run = d["runs"][0]
    rules = {}
    for comp in [run["tool"]["driver"]] + run["tool"].get("extensions", []):
        for r in comp.get("rules", []):
            rules[r["id"]] = r
    out = []
    for res in run["results"]:
        r = rules.get(res["ruleId"], {})
        props = r.get("properties", {})
        tags = props.get("tags", [])
        cwe = [int(t.split("cwe-")[1]) for t in tags if "cwe-" in t]
        ss = float(props.get("security-severity", 0) or 0)
        sev = 3 if ss >= 7 else 2 if ss >= 4 else 1
        prec = props.get("precision", "medium")
        conf = {"very-high": 3, "high": 3, "medium": 2, "low": 1}.get(prec, 2)
        loc = res["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        out.append(dict(tool="codeql", rule=res["ruleId"].split("/")[-1], file=uri if tag == "crapi" else os.path.basename(uri),
                        line=loc["region"]["startLine"], cwe=cwe, sev=sev, conf=conf))
    return out


def load(tag):
    src = "raw_repro"
    raw = {}
    b = json.load(open(f"{HERE}/{src}/bandit_{tag}.json", encoding="utf-8"))["results"]
    raw["bandit"] = [dict(tool="bandit", rule=r["test_id"] + ":" + r["test_name"], file=rel(r["filename"], tag),
                          line=r["line_number"], cwe=cwes_from(r.get("issue_cwe")),
                          sev=SEV[r["issue_severity"]], conf=SEV[r["issue_confidence"]]) for r in b]
    s = json.load(open(f"{HERE}/{src}/semgrep_{tag}.json", encoding="utf-8"))["results"]
    raw["semgrep"] = [dict(tool="semgrep", rule=r["check_id"].split(".")[-1], file=rel(r["path"], tag),
                           line=r["start"]["line"], cwe=cwes_from(r["extra"].get("metadata", {}).get("cwe")),
                           sev=SEV.get(r["extra"].get("severity", "INFO"), 1), conf=2) for r in s]
    for key, fn in (("fintech_v1", f"{HERE}/{src}/fintech_{tag}.json"), ("fintech_v2", f"{HERE}/raw_rev/fintechv2_{tag}.json")):
        f = json.load(open(fn, encoding="utf-8"))
        raw[key] = [dict(tool=key, rule=r["rule"], file=rel(r["file"], tag), line=r["line"], cwe=r["cwe"],
                         sev=SEV[r["severity"]], conf=3) for r in f]
    raw["codeql"] = load_codeql(tag)
    if tag == "crapi":  # restrict to the scanned file list (no tests / migrations)
        keep = {l.strip().split("workshop/", 1)[1] for l in open(f"{HERE}/crapi_files.txt", encoding="utf-8")}
        for k in raw:
            raw[k] = [x for x in raw[k] if x["file"] in keep]
    return raw


def keep_v1(x):
    if x["tool"] == "semgrep":
        return x["sev"] >= 2 or bool(set(x["cwe"]) & FIN_CRITICAL)
    return (x["sev"] >= 2 and x["conf"] >= 2) or bool(set(x["cwe"]) & FIN_CRITICAL)


def keep_v2(x):
    return keep_v1(x) or bool(set(x["cwe"]) & INJECTION)


def configs(raw):
    B, S, Q = raw["bandit"], raw["semgrep"], raw["codeql"]
    return {
        "Bandit": B,
        "Semgrep": S,
        "CodeQL": Q,
        "Bandit ∪ Semgrep": B + S,
        "Bandit ∪ Semgrep ∪ CodeQL": B + S + Q,
        "FT rules v1": raw["fintech_v1"],
        "FT rules v2": raw["fintech_v2"],
        "Gate v1 (accepted paper)": [x for x in B + S if keep_v1(x)] + raw["fintech_v1"],
        "Gate v2 without CodeQL": [x for x in B + S if keep_v2(x)] + raw["fintech_v2"],
        "Gate v2 (revised)": [x for x in B + S + Q if keep_v2(x)] + raw["fintech_v2"],
    }


def mcc(tp, fp, fn, tn):
    d = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return (tp * tn - fp * fn) / d if d else 0.0


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def score_bench(findings, manifest):
    by_file = defaultdict(list)
    for x in findings:
        by_file[x["file"]].append(x)
    c = dict(TP=0, FP=0, FN=0, TN=0, sFP=0, sTN=0)
    gen = dict(TP=0, FN=0); fin = dict(TP=0, FN=0)
    outcome = {}
    offt = 0
    for m in manifest:
        fs = by_file[m["file"]]
        hit = any(set(x["cwe"]) & set(m["cwe"]) for x in fs)
        offt += sum(1 for x in fs if not set(x["cwe"]) & set(m["cwe"]))
        if m["vulnerable"]:
            c["TP" if hit else "FN"] += 1
            (gen if m["generic"] else fin)["TP" if hit else "FN"] += 1
            outcome.setdefault(m["scenario"], {})["v"] = hit
        else:
            c["FP" if hit else "TN"] += 1
            c["sFP" if fs else "sTN"] += 1          # strict: ANY finding on a remediated file
            outcome.setdefault(m["scenario"], {})["f"] = bool(fs)
            outcome[m["scenario"]]["f_target"] = hit
    p, r, f1 = prf(c["TP"], c["FP"], c["FN"])
    sp, sr, sf1 = prf(c["TP"], c["sFP"], c["FN"])
    return dict(**c, precision=p, recall=r, f1=f1, mcc=mcc(c["TP"], c["FP"], c["FN"], c["TN"]),
                strict_precision=sp, strict_f1=sf1, strict_mcc=mcc(c["TP"], c["sFP"], c["FN"], c["sTN"]),
                recall_generic=gen["TP"] / 10, recall_fintech=fin["TP"] / 10,
                findings=len(findings), offtarget=offt), outcome


# ---------------- held-out adjudication ----------------
# label: ("doc", id) documented vulnerability, ("other", note) genuine but undocumented, ("fp", note)
VAMPI_GT = {
    "V1": "SQL injection", "V2": "Unauthorized password change (BOLA)", "V3": "Mass assignment (admin flag)",
    "V4": "Excessive data exposure (debug endpoint)", "V5": "User/password enumeration",
    "V6": "Regular-expression DoS", "V7": "Lack of rate limiting (login)", "V8": "JWT forgery via weak signing key",
}
VAMPI_ADJ = {
    ("user_model.py", 72, "B608"): ("doc", "V1"),
    ("config.py", 13, "B105"): ("doc", "V8"),
    ("config.py", 13, "avoid_hardcoded_config_SECRET_KEY"): ("doc", "V8"),
    ("config.py", 13, "FT11"): ("doc", "V8"),
    ("user_model.py", 59, "FT07"): ("doc", "V4"),
    ("app.py", 17, "B104"): ("other", "server binds 0.0.0.0"),
    ("user_model.py", 86, "B311"): ("fp", "randrange seeds demo book titles"),
    ("users.py", 122, "B105"): ("fp", "empty token default"),
    ("users.py", 124, "B105"): ("fp", "empty token default"),
    ("users.py", 199, "B105"): ("fp", "status message"),
    ("users.py", 197, "FT07"): ("fp", "status message, no password value"),
    ("books.py", 53, "FT07"): ("fp", "owner-visible book secret returned by design"),
    ("books.py", 65, "FT07"): ("fp", "owner reading own book"),
    ("json_schemas.py", 3, "FT07"): ("fp", "JSON-schema definition"),
    ("json_schemas.py", 13, "FT07"): ("fp", "JSON-schema definition"),
    ("json_schemas.py", 30, "FT07"): ("fp", "JSON-schema definition"),
}
CRAPI_GT = {
    "W1": "Mechanic report BOLA (Ch. 2)", "W2": "Layer-7 DoS via contact mechanic (Ch. 6)",
    "W3": "Order status mass assignment, free refund (Ch. 8)", "W4": "Unchecked order quantity, inflated refund (Ch. 9)",
    "W5": "SSRF via mechanic_api URL (Ch. 11)", "W6": "SQL injection in coupon redemption (Ch. 13)",
    "W7": "Unauthenticated order endpoint (Ch. 14)",
}
SEED = ("core/management/commands/seed_database.py", "crapi/apps.py")
CRAPI_ADJ = {}
for f in SEED:  # identical seeding code in two files
    for ln in (66, 73) if f == SEED[0] else (60, 67):
        CRAPI_ADJ[(f, ln, "B105")] = ("other", "hard-coded default mechanic passwords")
    for ln in (152, 153, 154) if f == SEED[0] else (146, 147, 148):
        CRAPI_ADJ[(f, ln, "B311")] = ("fp", "random used for seed data")
    CRAPI_ADJ[(f, 50 if f == SEED[0] else 44, "FT01")] = ("other", "Decimal price converted through float")
CRAPI_ADJ.update({
    (SEED[0], 220, "B501"): ("other", "TLS verification disabled"),
    (SEED[0], 220, "B113"): ("other", "HTTP call without timeout"),
    (SEED[0], 220, "use-timeout"): ("other", "HTTP call without timeout"),
    (SEED[0], 220, "disabled-cert-validation"): ("other", "TLS verification disabled"),
    (SEED[0], 245, "arbitrary-sleep"): ("fp", "startup wait"),
    ("crapi/mechanic/views.py", 54, "no-csrf-exempt"): ("fp", "token-authenticated JSON API"),
    ("crapi/mechanic/views.py", 427, "direct-use-of-jinja2"): ("fp", "Django template with autoescape"),
    ("crapi/merchant/views.py", 87, "B113"): ("other", "outbound call without timeout"),
    ("crapi/merchant/views.py", 87, "use-timeout"): ("other", "outbound call without timeout"),
    ("crapi/merchant/views.py", 91, "B501"): ("other", "TLS verification disabled"),
    ("crapi/merchant/views.py", 87, "disabled-cert-validation"): ("other", "TLS verification disabled"),
    ("crapi/shop/views.py", 148, "B501"): ("other", "TLS disabled on payment-gateway call"),
    ("crapi/shop/views.py", 141, "disabled-cert-validation"): ("other", "TLS disabled on payment-gateway call"),
    ("crapi/shop/views.py", 389, "B608"): ("doc", "W6"),
    ("crapi/shop/views.py", 388, "sqlalchemy-execute-raw-query"): ("doc", "W6"),
    ("crapi/shop/views.py", 389, "tainted-sql-string"): ("doc", "W6"),
    ("crapi/shop/views.py", 356, "open-never-closed"): ("fp", "code quality"),
    ("crapi/shop/views.py", 139, "FT01"): ("other", "payment amount computed in float"),
    ("crapi/shop/views.py", 200, "FT01"): ("other", "credit debited in float"),
    ("crapi/shop/views.py", 252, "FT01"): ("other", "refund credited in float"),
    ("crapi_site/settings.py", 68, "B105"): ("other", "hard-coded payment-gateway password"),
    ("crapi_site/settings.py", 68, "FT11"): ("other", "hard-coded payment-gateway password"),
    ("crapi_site/settings.py", 128, "missing-throttle-config"): ("doc", "W2"),
    ("crapi_site/settings.py", 176, "FT07"): ("fp", "database settings"),
    ("crapi_site/settings.py", 198, "FT07"): ("fp", "database settings"),
    ("crapi/user/models.py", 35, "no-null-string-field"): ("fp", "code quality"),
    ("crapi/user/models.py", 36, "no-null-string-field"): ("fp", "code quality"),
    ("crapi/user/models.py", 64, "no-null-string-field"): ("fp", "code quality"),
    ("crapi/user/models.py", 65, "no-null-string-field"): ("fp", "code quality"),
    ("crapi/user/models.py", 102, "no-null-string-field"): ("fp", "code quality"),
    ("crapi/user/models.py", 120, "no-null-string-field"): ("fp", "code quality"),
    ("setup.py", 18, "unspecified-open-encoding"): ("fp", "code quality"),
    ("utils/helper.py", 4, "B107"): ("fp", "empty default argument"),
    ("utils/jwt.py", 53, "B113"): ("other", "outbound call without timeout"),
    ("utils/jwt.py", 53, "use-timeout"): ("other", "outbound call without timeout"),
    ("utils/jwt.py", 53, "use-raise-for-status"): ("fp", "status handled explicitly"),
    ("utils/jwt.py", 54, "B501"): ("other", "TLS verification disabled"),
    ("utils/jwt.py", 53, "disabled-cert-validation"): ("other", "TLS verification disabled"),
    ("utils/jwt.py", 61, "unverified-jwt-decode"): ("other", "local decode without signature check; verification delegated"),
    ("utils/messages.py", 22, "B105"): ("fp", "message string"),
    ("utils/messages.py", 22, "FT11"): ("fp", "message string"),
    ("utils/mock_methods.py", 44, "B105"): ("fp", "test fixture"),
    ("utils/mock_methods.py", 57, "B105"): ("fp", "test fixture"),
    ("utils/mock_methods.py", 92, "B105"): ("fp", "test fixture"),
})
for f, ln in (("utils/mock_methods.py", 39), ("utils/mock_methods.py", 53), ("utils/mock_methods.py", 73),
              ("utils/mock_methods.py", 88), (SEED[0], 62), (SEED[0], 69), (SEED[1], 56), (SEED[1], 63)):
    CRAPI_ADJ[(f, ln, "FT07")] = ("fp", "fixture / seed data")

CODEQL_ADJ_FILE = f"{HERE}/codeql_adjudication.json"


def adjudicate(x, table, tag):
    for (f, l, rp), v in table.items():
        if x["file"] == f and x["line"] == l and x["rule"].startswith(rp):
            return v
    if x["tool"] == "codeql":
        cq = json.load(open(CODEQL_ADJ_FILE, encoding="utf-8")) if os.path.exists(CODEQL_ADJ_FILE) else {}
        k = f"{tag}|{x['file']}|{x['line']}|{x['rule']}"
        if k in cq:
            return tuple(cq[k])
    raise KeyError(f"unadjudicated {tag} finding: {x}")


def score_heldout(findings, table, gt, tag):
    labels = [adjudicate(x, table, tag) for x in findings]
    found = sorted({v for lab, v in labels if lab == "doc"})
    true = sum(lab in ("doc", "other") for lab, _ in labels)
    return dict(detected=found, n_detected=len(found), n_gt=len(gt), recall=len(found) / len(gt),
                findings=len(findings), true_findings=true, fp=len(findings) - true,
                precision=(true / len(findings)) if findings else None)


def main():
    manifest = json.load(open(f"{HERE}/manifest.json", encoding="utf-8"))
    out = {"bench": {}, "vampi": {}, "crapi": {}, "outcomes": {}}
    raw = load("bench")
    for name, fs in configs(raw).items():
        res, outc = score_bench(fs, manifest)
        out["bench"][name] = res
        out["outcomes"][name] = outc
    for tag, table, gt in (("vampi", VAMPI_ADJ, VAMPI_GT), ("crapi", CRAPI_ADJ, CRAPI_GT)):
        raw = load(tag)
        for name, fs in configs(raw).items():
            out[tag][name] = score_heldout(fs, table, gt, tag)
    out["vampi_gt"], out["crapi_gt"] = VAMPI_GT, CRAPI_GT
    json.dump(out, open(f"{HERE}/results_rev.json", "w", encoding="utf-8"), indent=1)
    print(f"{'config':28s} | bench TP FP  P    R    F1   MCC  sMCC  R-G  R-F | VAmPI det P    | crAPI det P")
    for name in out["bench"]:
        b, v, c = out["bench"][name], out["vampi"][name], out["crapi"][name]
        fmt = lambda x: f"{x:.2f}" if x is not None else " -  "
        print(f"{name:28s} | {b['TP']:2d} {b['FP']:2d} {b['precision']:.2f} {b['recall']:.2f} {b['f1']:.2f} {b['mcc']:.2f} {b['strict_mcc']:.2f}  "
              f"{b['recall_generic']:.1f}  {b['recall_fintech']:.1f} | {v['n_detected']}/8 {fmt(v['precision'])} ({v['findings']:2d}) | "
              f"{c['n_detected']}/7 {fmt(c['precision'])} ({c['findings']:2d})")


if __name__ == "__main__":
    main()
