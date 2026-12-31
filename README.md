# FinVulnBench and a FinTech-aware pre-deployment security gate

Artefacts for the paper

> J. Rout, *Detecting Vulnerabilities in AI-Generated FinTech APIs Before Deployment: A Domain-Aware Static Analysis Gate*, i-TRANS 2027 (Springer LNNS).

The repository contains a labelled benchmark of FinTech API weaknesses, an 11-rule FinTech static-analysis rule pack, a CI gate that combines it with Bandit, Semgrep and CodeQL, and every script and raw output needed to reproduce the paper's tables.

## Contents

| Path | What it is |
|---|---|
| `bench/`, `manifest.json` | **FinVulnBench**: 20 Flask endpoints, each vulnerable (`*_v.py`) and remediated (`*_f.py`), with labels and accepted CWEs |
| `make_benchmark.py` | Regenerates `bench/` and `manifest.json` |
| `fintech_checks.py` | FinTech rule pack **v1** (as submitted), FT01–FT11, standard-library `ast` only |
| `fintech_checks_v2.py` | Rule pack **v2** (FT07 limited to response contexts) |
| `FROZEN_RULES.sha256`, `FROZEN_RULES_V2.sha256` | Hashes of the frozen rule packs (v1 file also covers `evaluate.py`); see *Notes and limitations* for when v2 was recorded |
| `gate.py` | CI gate: runs Bandit + rules v2, merges Semgrep JSON / CodeQL SARIF, applies severity policy v2, exits 1 to block |
| `tests/` | Test suite for the gate and the recorded results (standard-library `unittest`) |
| `.github/workflows/security-gate.yml` | Example GitHub Actions workflow |
| `.github/workflows/tests.yml` | Runs the test suite on every pull request and on pushes to `main` |
| `evaluate.py`, `vampi_eval.py` | Original evaluation (submitted version) |
| `evaluate_rev.py` | Revised evaluation: 10 configurations, MCC, strict scoring, per-class outcomes, VAmPI and crAPI adjudication |
| `codeql_adjudication.json` | Manual labels for CodeQL findings on the held-out applications |
| `raw/` | Raw scanner outputs of the submitted paper |
| `raw_repro/` | Byte-identical re-run of the submitted scans, plus crAPI |
| `raw_rev/`, `cq/` | Rule pack v2 outputs, CodeQL SARIF and timings |
| `results_*.json` | Computed results (`results_rev.json` feeds every table of the revised paper) |
| `figures_rev.py`, `fig_rev/` | Paper figures |
| `run_codeql.sh`, `timing.sh` | CodeQL scans and runtime measurement |

The held-out applications are third-party code and are not redistributed; clone them as shown below.

## Use the gate on your own code

```bash
pip install bandit==1.9.4
python gate.py path/to/app/                      # Bandit + FinTech rules v2
python gate.py app/ --semgrep semgrep.json --codeql codeql.sarif --allow .gate-allow --json report.json
```

Exit status 1 means at least one finding survived the FinTech severity policy and the merge should be blocked. A file that cannot be read or parsed also blocks (`unscannable-file`). Exit status 2 means the gate itself could not run, for example because of a missing path or report. A reviewer can accept a specific finding by adding its `path:line:rule` key to `.gate-allow`.

## Run the tests

```bash
pip install bandit==1.9.4
python -m unittest discover -s tests -v
```

One test is an expected failure: FT03 does not detect a balance race written as `a.balance = a.balance - x`. Fixing it changes the frozen rules, so it is left for a future rule pack.

## Reproduce the paper

Tested on Linux with Python 3.13.

```bash
pip install bandit==1.9.4 semgrep==1.184.0 matplotlib
mkdir -p ext && cd ext
git clone https://github.com/semgrep/semgrep-rules && git -C semgrep-rules checkout 51e53c1
git clone https://github.com/erev0s/VAmPI && git -C VAmPI checkout f16052d
git clone https://github.com/OWASP/crAPI && git -C crAPI checkout 4f7d4cb
curl -L -o codeql.tgz https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-linux64.tar.gz && tar xzf codeql.tgz
cd ..
sha256sum -c FROZEN_RULES.sha256
sha256sum -c FROZEN_RULES_V2.sha256   # warns about one line: the recorded date

# FinVulnBench and VAmPI (submitted configuration)
bandit -r bench -f json -o raw_repro/bandit_bench.json -q
semgrep --config ext/semgrep-rules/python --metrics=off --json -q -o raw_repro/semgrep_bench.json bench
python fintech_checks.py bench > raw_repro/fintech_bench.json
V=ext/VAmPI
bandit -r $V -x $V/tests -f json -o raw_repro/bandit_vampi.json -q
semgrep --config ext/semgrep-rules/python --metrics=off --json -q -o raw_repro/semgrep_vampi.json --exclude tests $V
python fintech_checks.py $V/api_views $V/models $V/config.py $V/app.py > raw_repro/fintech_vampi.json

# crAPI workshop service (file list excludes tests and migrations)
bandit -f json -o raw_repro/bandit_crapi.json -q $(cat crapi_files.txt)
semgrep --config ext/semgrep-rules/python --metrics=off --json -q -o raw_repro/semgrep_crapi.json $(cat crapi_files.txt)
python fintech_checks.py $(cat crapi_files.txt) > raw_repro/fintech_crapi.json

# Rule pack v2
python fintech_checks_v2.py bench > raw_rev/fintechv2_bench.json
python fintech_checks_v2.py $V/api_views $V/models $V/config.py $V/app.py > raw_rev/fintechv2_vampi.json
python fintech_checks_v2.py $(cat crapi_files.txt) > raw_rev/fintechv2_crapi.json

# CodeQL, evaluation, figures
./run_codeql.sh
python evaluate_rev.py
python figures_rev.py
```

`evaluate_rev.py` raises an error if any held-out finding has no manual label, so a changed tool version cannot silently alter the results.

## Notes and limitations

FinVulnBench is small, single-framework and was written with LLM assistance by the same author as the rules, so its results are optimistic; the held-out applications are the main evidence. See Sect. 7.3 of the paper.

**Order of the held-out runs.** Rule pack v1 was run on VAmPI and crAPI before rule pack v2 was frozen (29 December 2026, 16:34 UTC; see `FROZEN_RULES_V2.sha256`). By file timestamps, the v2 run on VAmPI finished a few seconds before the v2 hash was recorded, and the v2 run on crAPI finished in the same second as the hash. Because v1 results for both applications already existed, they are not fully independent held-out tests of v2.

**Known rule gap.** FT03 detects a balance race written as `a.balance -= x` but not as `a.balance = a.balance - x`.

## Licence

Code and benchmark: MIT (see `LICENSE`). Third-party applications used for evaluation keep their own licences.
