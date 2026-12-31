"""Held-out evaluation on VAmPI (erev0s/VAmPI, commit f16052d).

Ground truth = the 8 vulnerabilities documented in the VAmPI README, located
in the vulnerable code branch of the named function. Every finding is manually
adjudicated: 'doc' (hits a documented vuln), 'other' (real issue not in the
README list) or 'fp' (false positive).
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evaluate import load, configs

GT = {
    "V1": ("SQL injection", "user_model.py", 70, 81),
    "V2": ("Unauthorized password change (BOLA)", "users.py", 179, 203),
    "V3": ("Mass assignment (admin flag)", "users.py", 52, 82),
    "V4": ("Excessive data exposure (debug endpoint)", "user_model.py", 58, 67),
    "V5": ("User/password enumeration", "users.py", 85, 114),
    "V6": ("Regular-expression DoS", "users.py", 132, 176),
    "V7": ("Lack of rate limiting (login)", "users.py", 85, 114),
    "V8": ("JWT forgery via weak signing key", "config.py", 1, 30),
}

# (file, line, rule-prefix) -> (label, vuln-id or note)
ADJ = {
    ("user_model.py", 72, "B608"): ("doc", "V1"),
    ("config.py", 13, "B105"): ("doc", "V8"),
    ("config.py", 13, "avoid_hardcoded_config_SECRET_KEY"): ("doc", "V8"),
    ("config.py", 13, "FT11"): ("doc", "V8"),
    ("user_model.py", 59, "FT07"): ("doc", "V4"),
    ("app.py", 17, "B104"): ("other", "server binds 0.0.0.0"),
    ("user_model.py", 86, "B311"): ("fp", "randrange seeds demo book titles"),
    ("users.py", 122, "B105"): ("fp", "empty token default"),
    ("users.py", 124, "B105"): ("fp", "empty token default"),
    ("users.py", 199, "B105"): ("fp", "status message 'Password: Updated.'"),
    ("users.py", 197, "FT07"): ("fp", "status message, no password value"),
    ("books.py", 53, "FT07"): ("fp", "book secret returned by design; real flaw is V-BOLA, not field choice"),
    ("books.py", 65, "FT07"): ("fp", "owner reading own book"),
    ("json_schemas.py", 3, "FT07"): ("fp", "JSON-schema definition"),
    ("json_schemas.py", 13, "FT07"): ("fp", "JSON-schema definition"),
    ("json_schemas.py", 30, "FT07"): ("fp", "JSON-schema definition"),
}


def adjudicate(x):
    for (f, l, rp), v in ADJ.items():
        if x["file"] == f and x["line"] == l and x["rule"].startswith(rp):
            return v
    raise KeyError(f"unadjudicated finding {x}")


def main():
    raw = load("vampi")
    out = {}
    for name, fs in configs(raw).items():
        labels = [adjudicate(x) for x in fs]
        found = sorted({v for lab, v in labels if lab == "doc"})
        true = sum(lab in ("doc", "other") for lab, _ in labels)
        out[name] = dict(detected=found, n_detected=len(found), recall=len(found) / len(GT),
                         findings=len(fs), true_findings=true,
                         precision=(true / len(fs)) if fs else None,
                         fp=sum(lab == "fp" for lab, _ in labels))
        pr = f"{out[name]['precision']:.2f}" if fs else "  - "
        print(f"{name:28s} vulns {len(found)}/8 {found}  findings={len(fs):2d} true={true:2d} P={pr}")
    # union of all raw tools without triage, for reference
    allraw = raw["bandit"] + raw["semgrep"] + raw["fintech"]
    labels = [adjudicate(x) for x in allraw]
    found = sorted({v for lab, v in labels if lab == "doc"})
    print("All tools, no triage          vulns", len(found), found)
    out["All tools, no triage"] = dict(detected=found, n_detected=len(found), recall=len(found) / 8,
                                       findings=len(allraw), true_findings=sum(l in ("doc", "other") for l, _ in labels))
    json.dump(dict(ground_truth=GT, results=out), open("results_vampi.json", "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main()
