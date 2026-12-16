#!/usr/bin/env bash
# mayhem/build.sh — build trilogy (libtrilogy, sanitized) + the fuzz harnesses, and upstream's
# offline unit tests with normal flags. Runs in /mayhem as `mayhem`; re-runnable and offline
# (only needs libssl-dev from the image).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:?STANDALONE_FUZZ_MAIN must be set (provided by the base image)}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/mayhem/build"
rm -rf "$B"
mkdir -p "$B/fuzz" "$B/test"

SOURCES=$(find src -name '*.c' | LC_ALL=C sort)
OPENSSL="-lssl -lcrypto"

# compile_lib <outdir> <cflags...>: every upstream source into <outdir>/libtrilogy.a
compile_lib() {
  local out="$1"; shift
  local objs=() s o
  for s in $SOURCES; do
    o="$out/$(echo "${s%.c}" | tr / _).o"
    objs+=("$o")
    $CC "$@" -std=gnu99 -iquote inc -c "$s" -o "$o" &
    while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
  done
  # wait for each job individually so a failed compile fails the build
  for o in $(jobs -p); do wait "$o"; done
  rm -f "$out/libtrilogy.a"
  ar rcs "$out/libtrilogy.a" "${objs[@]}"
}

# 1) libtrilogy with the fuzz flags (instrumented: SanCov + ASan/UBSan, DWARF 3).
compile_lib "$B/fuzz" $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
for h in fuzz_client fuzz_stmt fuzz_parse fuzz_column_row fuzz_packet_parser; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu99 -iquote inc $LIB_FUZZING_ENGINE \
    "mayhem/harnesses/$h.c" "$B/fuzz/lsan_off.o" "$B/fuzz/libtrilogy.a" $OPENSSL -o "$SRC/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=gnu99 -iquote inc \
    "mayhem/harnesses/$h.c" "$B/fuzz/standalone_main.o" "$B/fuzz/lsan_off.o" "$B/fuzz/libtrilogy.a" \
    $OPENSSL -o "$SRC/$h-standalone"
done

# 3) Upstream's offline unit tests, normal flags (as upstream's Makefile: -O1, gnu99).
compile_lib "$B/test" -O1 -g $COVERAGE_FLAGS
# Left out: files that connect to a live MySQL server (test/client/escape_test.c and
# eof_packet_test.c need none, so they are built).
TEST_SOURCES=$(find test -name '*.c' ! -name runner.c ! -name fuzz.c ! -name blocking_test.c \
  ! -name socket_test.c \
  ! -path test/client/auth_test.c ! -path test/client/change_db_test.c \
  ! -path test/client/connect_test.c ! -path test/client/ping_test.c \
  ! -path test/client/set_option_test.c ! -path test/client/stmt_close_test.c \
  ! -path test/client/stmt_execute_test.c ! -path test/client/stmt_prepare_test.c \
  ! -path test/client/stmt_reset_test.c | LC_ALL=C sort)
$CC -O1 -g $COVERAGE_FLAGS -std=gnu99 -iquote inc -Wno-strict-prototypes \
  mayhem/test_runner.c $TEST_SOURCES "$B/test/libtrilogy.a" $OPENSSL -o "$B/test/runner"

echo "build.sh: OK"
