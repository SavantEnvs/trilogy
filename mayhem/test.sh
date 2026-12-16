#!/usr/bin/env bash
# mayhem/test.sh — run upstream's offline unit tests (built by build.sh) and report CTRF counts.
# The tests assert parsed field values and built packet bytes (greatest ASSERT_*), so a no-op
# library fails them.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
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

RUNNER="$SRC/mayhem/build/test/runner"
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — run mayhem/build.sh first" >&2
  emit_ctrf greatest 0 1 0
  exit 1
fi

out=$("$RUNNER" 2>&1); rc=$?
echo "$out" | tail -n 5
line=$(echo "$out" | grep -E '^Pass: [0-9]+, fail: [0-9]+, skip: [0-9]+' | tail -n 1)
if [ -z "$line" ]; then
  echo "test.sh: no greatest summary line (runner exit $rc)" >&2
  emit_ctrf greatest 0 1 0
  exit 1
fi
passed=$(echo "$line" | sed -E 's/^Pass: ([0-9]+).*/\1/')
failed=$(echo "$line" | sed -E 's/.*fail: ([0-9]+).*/\1/')
skipped=$(echo "$line" | sed -E 's/.*skip: ([0-9]+).*/\1/')
if [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; then failed=1; fi
if [ "$passed" -eq 0 ]; then failed=$(( failed + 1 )); fi
emit_ctrf greatest "$passed" "$failed" "$skipped"
