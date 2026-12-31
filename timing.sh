#!/bin/bash
cd "$(dirname "$0")"
for i in 1 2 3; do
  s=$(date +%s.%N); bandit -r bench -f json -o /dev/null -q; e=$(date +%s.%N); echo "bandit $i $(echo "$e-$s"|bc)"
  s=$(date +%s.%N); python3 fintech_checks.py bench > /dev/null; e=$(date +%s.%N); echo "fintech $i $(echo "$e-$s"|bc)"
  s=$(date +%s.%N); semgrep --config ext/semgrep-rules/python --metrics=off --json -q -o /dev/null bench; e=$(date +%s.%N); echo "semgrep $i $(echo "$e-$s"|bc)"
done
