#!/usr/bin/env bash
# Compile everything, run the tests, then run the analyzer on the sample log.
set -euo pipefail

rm -rf out
mkdir -p out
javac -d out $(find src -name '*.java')

echo "== Running tests =="
java -cp out securelog.TestRunner

echo
echo "== Running analyzer on sample-logs/auth.log =="
java -cp out securelog.Main sample-logs/auth.log --threshold 5 --window 60
