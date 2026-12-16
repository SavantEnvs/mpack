#!/usr/bin/env bash
#
# mayhem/build.sh — build mpack's fuzz targets and its unit test suite.
#
# Outputs (all under the gitignored /.build/):
#   .build/fuzz/mpack-fuzz             upstream AFL harness (test/fuzz/fuzz.c, via upstream's
#                                      test/fuzz/Makefile) built with afl-clang-fast + sanitizers
#   .build/mayhem/<name>               libFuzzer harnesses from mayhem/harnesses/
#   .build/mayhem/<name>-standalone    run-once reproducers of the same harnesses
#   .build/unit/mpack-test             upstream unit test runner (normal flags), run by test.sh
#
# The fuzz builds use upstream's fuzz configuration (test/fuzz/fuzz-config.h: small buffer and
# page sizes so the flush/grow paths are hit) plus -DDEBUG (read/write tracking, assertions,
# the pseudo-JSON printers) and MPACK_EXTENSIONS=1 (ext types).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

FUZZ_DEFS="-include test/fuzz/fuzz-config.h -DDEBUG -DMPACK_EXTENSIONS=1 -Isrc"
OUT=.build/mayhem
mkdir -p "$OUT/obj"

# 1) the library, sanitized + DWARF 3, compiled twice: with SanCov edge instrumentation
#    (-fsanitize=fuzzer-no-link) for the libFuzzer binaries, and without it for the standalone
#    reproducers (which link no libFuzzer runtime, and must also link with SANITIZER_FLAGS empty).
SANCOV_FLAGS="-fsanitize=fuzzer-no-link"
compile_set() { # <objdir> <extra flags...>
    local dir=$1; shift
    mkdir -p "$dir"
    for src in src/mpack/*.c; do
        # shellcheck disable=SC2086
        $CC -c $FUZZ_DEFS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS "$@" "$src" -o "$dir/$(basename "$src" .c).o"
    done
    for h in $HARNESSES; do
        # shellcheck disable=SC2086
        $CC -c $FUZZ_DEFS -Imayhem/harnesses -O1 $SANITIZER_FLAGS $DEBUG_FLAGS "$@" \
            "mayhem/harnesses/${h}_fuzzer.c" -o "$dir/${h}_fuzzer.o"
    done
}
HARNESSES="tree reader expect stream roundtrip"
compile_set "$OUT/obj-fuzz" $SANCOV_FLAGS
compile_set "$OUT/obj-standalone"
LIB_FUZZ=("$OUT"/obj-fuzz/mpack*.o)
LIB_STANDALONE=("$OUT"/obj-standalone/mpack*.o)
# shellcheck disable=SC2086
$CC -c $SANITIZER_FLAGS $DEBUG_FLAGS mayhem/lsan_off.c -o "$OUT/obj/lsan_off.o"
# shellcheck disable=SC2086
$CC -c $SANITIZER_FLAGS $DEBUG_FLAGS "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

# 2) libFuzzer harnesses + standalone reproducers
for h in $HARNESSES; do
    name="mpack-$h-fuzzer"
    # shellcheck disable=SC2086
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj-fuzz/${h}_fuzzer.o" \
        "${LIB_FUZZ[@]}" "$OUT/obj/lsan_off.o" -lm -o "$OUT/$name"
    # shellcheck disable=SC2086
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj-standalone/${h}_fuzzer.o" \
        "${LIB_STANDALONE[@]}" "$OUT/obj/lsan_off.o" -lm -o "$OUT/$name-standalone"
done

# 3) upstream's AFL harness through upstream's own Makefile (stdin input, output
#    .build/fuzz/mpack-fuzz). The Makefile's -O0 -DDEBUG -g come first; our flags follow, so
#    -gdwarf-3 wins. Clean its objects first so a flag change can't leave stale objects.
rm -rf .build/fuzz
AFL_QUIET=1 make -f test/fuzz/Makefile -j"$MAYHEM_JOBS" CC=afl-clang-fast \
    CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -DMPACK_EXTENSIONS=1" \
    LDFLAGS="$SANITIZER_FLAGS $SRC/$OUT/obj/lsan_off.o -lm"

# 4) upstream unit test suite (test/unit/src), normal flags, one configuration: every
#    feature on, debug (tracking + assertions), as test/unit/configure.py's
#    "everything" debug variant.
mkdir -p .build/unit
# shellcheck disable=SC2086
${CC} -O0 -g -DDEBUG $COVERAGE_FLAGS -Isrc -Itest/unit/src \
    -DMPACK_VARIANT_BUILDS=1 -DMPACK_HAS_CONFIG=1 \
    -DMPACK_READER=1 -DMPACK_WRITER=1 -DMPACK_EXPECT=1 -DMPACK_NODE=1 \
    -DMPACK_COMPATIBILITY=1 -DMPACK_EXTENSIONS=1 \
    -DMPACK_STDLIB=1 -DMPACK_MALLOC=test_malloc -DMPACK_FREE=test_free -DMPACK_STDIO=1 \
    src/mpack/*.c test/unit/src/*.c -lm -o .build/unit/mpack-test

echo "mayhem/build.sh: done"
