"""Normalise scanner output and score detectors on FinVulnBench."""
import json, os, re, sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
SEV = {"LOW": 1, "INFO": 1, "MEDIUM": 2, "WARNING": 2, "HIGH": 3, "ERROR": 3}


def cwes_from(meta):
    if meta is None:
        return []
    if isinstance(meta, (int,)):
        return [meta]
    if isinstance(meta, dict):
        return [int(meta.get("id", 0))]
    if isinstance(meta, str):
        meta = [meta]
    out = []
    for m in meta:
        out += [int(x) for x in re.findall(r"CWE-(\d+)", str(m))]
    return out


def load(tag):
    raw = {}
    b = json.load(open(f"{HERE}/raw/bandit_{tag}.json"))["results"]
    raw["bandit"] = [dict(tool="bandit", rule=r["test_id"] + ":" + r["test_name"], file=os.path.basename(r["filename"]),
                          path=r["filename"], line=r["line_number"], cwe=cwes_from(r.get("issue_cwe")),
                          sev=SEV[r["issue_severity"]], conf=SEV[r["issue_confidence"]]) for r in b]
    s = json.load(open(f"{HERE}/raw/semgrep_{tag}.json"))["results"]
    raw["semgrep"] = [dict(tool="semgrep", rule=r["check_id"].split(".")[-1], file=os.path.basename(r["path"]),
                           path=r["path"], line=r["start"]["line"], cwe=cwes_from(r["extra"].get("metadata", {}).get("cwe")),
                           sev=SEV.get(r["extra"].get("severity", "INFO"), 1), conf=2) for r in s]
    f = json.load(open(f"{HERE}/raw/fintech_{tag}.json"))
    raw["fintech"] = [dict(tool="fintech", rule=r["rule"], file=os.path.basename(r["file"]), path=r["file"],
                           line=r["line"], cwe=r["cwe"], sev=SEV[r["severity"]], conf=3) for r in f]
    return raw


# CWE classes kept regardless of tool-assigned severity because they are
# directly exploitable in payment systems (weak randomness for OTPs/references,
# hard-coded keys, weak crypto, card data in logs, broken TLS).
FIN_CRITICAL = {330, 338, 259, 798, 321, 327, 328, 532, 295}


def fin_policy(x):
    return (x["sev"] >= 2 and x["conf"] >= 2) or bool(set(x["cwe"]) & FIN_CRITICAL)


def configs(raw):
    sev_b = [x for x in raw["bandit"] if x["sev"] >= 2 and x["conf"] >= 2]
    sev_s = [x for x in raw["semgrep"] if x["sev"] >= 2]
    triaged_b = [x for x in raw["bandit"] if fin_policy(x)]
    triaged_s = [x for x in raw["semgrep"] if x["sev"] >= 2 or set(x["cwe"]) & FIN_CRITICAL]
    return {
        "Bandit": raw["bandit"],
        "Semgrep (community rules)": raw["semgrep"],
        "Bandit + Semgrep (union)": raw["bandit"] + raw["semgrep"],
        "Severity triage only": sev_b + sev_s,
        "Gate w/o FinTech rules": triaged_b + triaged_s,
        "FinTech rules only": raw["fintech"],
        "Proposed gate (full)": triaged_b + triaged_s + raw["fintech"],
    }


def score_bench(findings, manifest, subset=None):
    by_file = defaultdict(list)
    for x in findings:
        by_file[x["file"]].append(x)
    tp = fp = fn = tn = 0
    offtarget = 0
    detail = {}
    for m in manifest:
        if subset is not None and m["generic"] != subset:
            continue
        hits = [x for x in by_file[m["file"]] if set(x["cwe"]) & set(m["cwe"])]
        offtarget += len([x for x in by_file[m["file"]] if not (set(x["cwe"]) & set(m["cwe"]))])
        detail[m["file"]] = [f'{x["tool"]}:{x["rule"]}@{x["line"]}' for x in hits]
        if m["vulnerable"]:
            tp += bool(hits); fn += not hits
        else:
            fp += bool(hits); tn += not hits
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=p, recall=r, f1=f1,
                total=len(findings), offtarget=offtarget), detail


def main():
    manifest = json.load(open(f"{HERE}/manifest.json"))
    raw = load("bench")
    res = {}
    for name, fs in configs(raw).items():
        allm, detail = score_bench(fs, manifest)
        gen, _ = score_bench(fs, manifest, True)
        fin, _ = score_bench(fs, manifest, False)
        res[name] = dict(all=allm, generic=gen, fintech=fin, detail=detail)
        print(f"{name:28s} TP={allm['TP']:2d} FP={allm['FP']:2d} FN={allm['FN']:2d} "
              f"P={allm['precision']:.2f} R={allm['recall']:.2f} F1={allm['f1']:.2f} | "
              f"generic R={gen['recall']:.2f} fintech R={fin['recall']:.2f} | n={allm['total']} off={allm['offtarget']}")
    # per scenario detection matrix
    matrix = {}
    for m in manifest:
        row = {}
        for name in ("Bandit", "Semgrep (community rules)", "Proposed gate (full)"):
            row[name] = bool(res[name]["detail"][m["file"]])
        matrix[m["file"]] = dict(row, category=m["category"], vulnerable=m["vulnerable"], generic=m["generic"])
    json.dump(dict(results={k: {kk: vv for kk, vv in v.items()} for k, v in res.items()}, matrix=matrix),
              open(f"{HERE}/results_bench.json", "w"), indent=1)


if __name__ == "__main__":
    main()
