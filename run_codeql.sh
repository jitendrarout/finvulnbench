#!/bin/bash
# CodeQL scans for the revision: benchmark, VAmPI, crAPI workshop
set -e
cd "$(dirname "$0")"
CQ=ext/codeql/codeql
SUITE=$(ls -d ext/codeql/qlpacks/codeql/python-queries/*/codeql-suites/python-security-extended.qls)
for pair in "bench:bench" "vampi:ext/VAmPI" "crapi:ext/crAPI/services/workshop"; do
  name=${pair%%:*}; src=${pair#*:}
  s=$(date +%s.%N)
  $CQ database create cq/db_$name --language=python --source-root=$src --overwrite -q
  $CQ database analyze cq/db_$name $SUITE --format=sarif-latest --output=cq/codeql_$name.sarif -q --threads=2
  e=$(date +%s.%N)
  echo "codeql $name $(echo "$e-$s"|bc)" >> cq/timing.txt
done
echo done
