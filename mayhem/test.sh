#!/usr/bin/env bash
#
# mayhem/test.sh — run mpack's own unit test suite (test/unit, built by mayhem/build.sh).
# The suite asserts decoded/encoded values and golden pseudo-JSON output against
# test/messagepack + test/pseudojson; it prints "Unit testing complete. F failures in N checks."
# Must run from the repo root (the suite opens test/... by relative path and writes
# scratch files mpack-test-file / mpack-test-dir, which upstream's .gitignore covers).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

runner=.build/unit/mpack-test
if [ ! -x "$runner" ]; then
  echo "test.sh: $runner missing — mayhem/build.sh must build it" >&2
  emit_ctrf "mpack-unit" 0 1
  exit 1
fi

log=$(mktemp)
"$runner" >"$log" 2>&1
rc=$?
tail -n 5 "$log"
summary=$(grep -E '^Unit testing complete\. [0-9]+ failures in [0-9]+ checks\.' "$log" | tail -n1)
rm -f "$log"
if [ -z "$summary" ]; then
  echo "test.sh: no summary line from the unit suite (rc=$rc)" >&2
  emit_ctrf "mpack-unit" 0 1
  exit 1
fi
failures=$(echo "$summary" | sed -E 's/.* ([0-9]+) failures in ([0-9]+) checks.*/\1/')
checks=$(echo "$summary" | sed -E 's/.* ([0-9]+) failures in ([0-9]+) checks.*/\2/')
# a run with too few checks means the suite did not really run
if [ "$checks" -lt 1000 ]; then
  echo "test.sh: only $checks checks ran" >&2
  failures=$(( failures + 1 ))
fi
if [ "$rc" -ne 0 ] && [ "$failures" -eq 0 ]; then failures=1; fi
emit_ctrf "mpack-unit" $(( checks - failures > 0 ? checks - failures : 0 )) "$failures"
