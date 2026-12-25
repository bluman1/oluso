#!/bin/sh
# Runs every benchmark in docs/benchmarks.md and prints its tables. PYTHON and NODE name the programs to use.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp)
trap 'rm -f "$work"' EXIT
"${PYTHON:-python3}" "$here/bench.py" workload "$work"
echo "Python"
"${PYTHON:-python3}" "$here/bench.py" run "$work"
echo
echo "JavaScript"
"${NODE:-node}" "$here/bench.mjs" "$work"
