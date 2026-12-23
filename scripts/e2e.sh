#!/usr/bin/env bash
# End-to-end benchmark against vulnerable-app.
#
#   1. planted flaws ON:  the scanner must find exactly the flaws in expected-leaks.txt
#                         (no misses, no false alarms) and exit 1
#   2. planted flaws OFF: the scanner must find nothing, with no invalid tests, and exit 0
#
# Usage: scripts/e2e.sh [--build]     (PORT=8080 by default)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PORT:-8080}"
BASE="http://localhost:$PORT"
APP_JAR="$ROOT/vulnerable-app/target/vulnerable-app-0.1.0.jar"
SCANNER_JAR="$ROOT/scanner/target/bola-scanner.jar"
OUT="${E2E_OUT:-$ROOT/target/e2e}"
mkdir -p "$OUT"

if [[ "${1:-}" == "--build" || ! -f "$APP_JAR" || ! -f "$SCANNER_JAR" ]]; then
  echo "building..."
  (cd "$ROOT/vulnerable-app" && mvn -q -B -DskipTests package)
  (cd "$ROOT/scanner" && mvn -q -B -DskipTests package)
fi

APP_PID=""
stop_app() { if [[ -n "$APP_PID" ]]; then kill "$APP_PID" 2>/dev/null || true; wait "$APP_PID" 2>/dev/null || true; APP_PID=""; fi; }
trap stop_app EXIT

start_app() {
  java -jar "$APP_JAR" --server.port="$PORT" "$@" > "$OUT/app.log" 2>&1 &
  APP_PID=$!
  for _ in $(seq 1 120); do
    if curl -sf -o /dev/null "$BASE/v3/api-docs"; then return 0; fi
    if ! kill -0 "$APP_PID" 2>/dev/null; then echo "app exited; see $OUT/app.log"; exit 2; fi
    sleep 0.5
  done
  echo "app didn't start within 60s; see $OUT/app.log"; exit 2
}

scan() { # $1 = report name; prints scanner output, returns its exit code
  set +e
  java -jar "$SCANNER_JAR" --config "$ROOT/examples/vulnerable-app.bola.yml" \
    --spec "$BASE/v3/api-docs" --base-url "$BASE" --allow-writes --json "$OUT/$1.json" > "$OUT/$1.txt"
  local code=$?
  set -e
  return $code
}

leaks() { # "KIND METHOD PATH" per leak, sorted
  python3 -c 'import json,sys
r=json.load(open(sys.argv[1]))
print("\n".join(sorted(x["kind"]+" "+x["endpoint"] for x in r["results"] if x["classification"]["verdict"]=="LEAK")))' "$1"
}
summary() { python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["summary"]; print(" ".join(f"{k}={v}" for k,v in s.items()))' "$1"; }

FAILED=0

echo "== run 1: planted flaws ON"
start_app
code=0; scan flawed || code=$?
stop_app
grep -v '^#' "$ROOT/scripts/expected-leaks.txt" | sort > "$OUT/expected.txt"
leaks "$OUT/flawed.json" > "$OUT/found.txt"
missed=$(comm -23 "$OUT/expected.txt" "$OUT/found.txt")
extra=$(comm -13 "$OUT/expected.txt" "$OUT/found.txt")
planted=$(wc -l < "$OUT/expected.txt" | tr -d ' ')
hits=$(comm -12 "$OUT/expected.txt" "$OUT/found.txt" | wc -l | tr -d ' ')
echo "   $(summary "$OUT/flawed.json")"
echo "   detected $hits/$planted planted flaws, $(echo -n "$extra" | grep -c . || true) false alarm(s), exit code $code"
[[ -n "$missed" ]] && { echo "   MISSED:"; echo "$missed" | sed 's/^/     /'; FAILED=1; }
[[ -n "$extra" ]] && { echo "   FALSE ALARMS:"; echo "$extra" | sed 's/^/     /'; FAILED=1; }
[[ "$code" == 1 ]] || { echo "   expected exit code 1"; FAILED=1; }

echo "== run 2: planted flaws OFF"
start_app --demo.planted-flaw.enabled=false
code=0; scan fixed || code=$?
stop_app
echo "   $(summary "$OUT/fixed.json")"
found=$(leaks "$OUT/fixed.json")
invalid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["summary"]["invalid"])' "$OUT/fixed.json")
[[ -z "$found" ]] || { echo "   FALSE ALARMS:"; echo "$found" | sed 's/^/     /'; FAILED=1; }
[[ "$invalid" == 0 ]] || { echo "   $invalid invalid test(s)"; FAILED=1; }
[[ "$code" == 0 ]] || { echo "   expected exit code 0, got $code"; FAILED=1; }

echo
if [[ $FAILED == 0 ]]; then echo "E2E PASSED (reports in $OUT)"; else echo "E2E FAILED (reports in $OUT)"; fi
exit $FAILED
