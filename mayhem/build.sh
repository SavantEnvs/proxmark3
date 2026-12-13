#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

TARGETS="hf_mf_view trace_list nfc_decode data_asn1 lf_search hf_iclass_view hf_mfu_view hf_mfdes_view hf_view lf_view wiegand_decode hf_decoders cli hf_emrtd_info"
# Upstream's own options: a host-only client without Qt/Bluetooth/Python/readline/PCSC.
PM3_MAKE=(SKIPQT=1 SKIPBT=1 SKIPPYTHON=1 SKIPREADLINE=1 SKIPLINENOISE=1 SKIPPCSC=1 CC="$CC" CXX="$CXX")
OUT="$SRC/mayhem/out"
mkdir -p "$OUT" "$OUT/obj"

# Both client builds share client/obj, so each starts with upstream's `make client/clean`.
# CFLAGS from the environment replace upstream's DEFCFLAGS (which carry -Werror, tuned for gcc)
# while keeping its own += defines/includes.

# 1) The client, instrumented: ASan+UBSan (halting) + SanCov + DWARF 3. No libgd (SKIPGD=1): the
#    image commands (hf waveshare/goodisplay load) are not fuzzed.
#    -fno-sanitize=function: the vendored argtable3 (client/deps/cliparser) calls every option's
#    reset/scan callback through a void(*)(void*) pointer, which trips UBSan's function check on
#    every command line; the rest of UBSan stays on and halting.
make -s client/clean >/dev/null
FUZZ_CFLAGS="$SANITIZER_FLAGS -fno-sanitize=function $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link"
CFLAGS="$FUZZ_CFLAGS" CXXFLAGS="$FUZZ_CFLAGS" LDFLAGS="$SANITIZER_FLAGS -fno-sanitize=function" \
    make -j"$MAYHEM_JOBS" client "${PM3_MAKE[@]}" SKIPGD=1

# 2) The harnesses: every client object but the CLI's main(), plus proxmark3.c rebuilt as the
#    library (-DLIBPM3, as upstream's client/experimental_lib does), plus the vendored static libs.
INC=(-Iclient/src -Iclient/include -Iinclude -Icommon -Icommon_fpga -Iclient/deps/amiitool -Iclient/deps/cliparser -Iclient/deps/hardnested -Iclient/deps/id48/public -Iclient/deps/liblua -Iclient/deps/jansson -Icommon/mbedtls -Iclient/deps/reveng -Iclient/deps/tinycbor -Iclient/deps/whereami -Iclient/deps/mqtt -Iclient/deps/vec)
"$CC" $FUZZ_CFLAGS -DLIBPM3 -DHAVE_ZLIB -DHAVE_SNPRINTF "${INC[@]}" -c client/src/proxmark3.c -o "$OUT/obj/proxmark3_lib.o"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/obj/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"
mapfile -t OBJS < <(find client/obj -name '*.o' ! -path client/obj/proxmark3.o | LC_ALL=C sort)
LIBS=(client/deps/amiitool/libamiibo.a client/deps/cliparser/libcliparser.a client/deps/hardnested/libhardnested.a
      client/deps/id48/src/libid48.a client/deps/liblua/liblua.a client/deps/jansson/libjansson.a client/obj/libmbedtls.a
      client/deps/reveng/libreveng.a client/deps/tinycbor/tinycbor.a client/deps/whereami/libwhereami.a client/deps/mqtt/mqtt.a
      -ldl -latomic -lbz2 -llz4 -lz -lm -lpthread)
for t in $TARGETS; do
    "$CC" $FUZZ_CFLAGS -DPM3_TARGET="\"$t\"" "${INC[@]}" -c mayhem/fuzz_pm3.c -o "$OUT/obj/fuzz_$t.o"
    "$CXX" $SANITIZER_FLAGS -fno-sanitize=function $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/fuzz_$t.o" \
        "$OUT/obj/proxmark3_lib.o" "$OUT/obj/lsan_off.o" "${OBJS[@]}" "${LIBS[@]}" -o "$OUT/fuzz_$t"
    "$CXX" $SANITIZER_FLAGS -fno-sanitize=function $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj/fuzz_$t.o" \
        "$OUT/obj/proxmark3_lib.o" "$OUT/obj/lsan_off.o" "${OBJS[@]}" "${LIBS[@]}" -o "$OUT/fuzz_$t-standalone"
done

# 3) The client with the project's normal flags, last, so it is left at client/proxmark3: the
#    functional-test oracle (mayhem/test.sh runs upstream's tools/pm3_tests.sh on it, which expects
#    that path and finds client/resources from it). With libgd, as upstream CI builds it, so the
#    suite's two image tests (hf waveshare/goodisplay load) run too.
make -s client/clean >/dev/null
env -u LDFLAGS CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" make -j"$MAYHEM_JOBS" client "${PM3_MAKE[@]}"
# ...and the rest of upstream's HOST_TARGETS, which `make check` also tests: the MIFARE Classic key
# recovery tools (mfkey*, staticnested*, nonce2key, mf_nonce_brute; built on common/crapto1), the
# DESFire/Ultralight-C brute forcers, fpga_compress and the CryptoRF tools. Same normal flags.
env -u LDFLAGS CFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" make -j"$MAYHEM_JOBS" \
    mfc_card_only mfc_card_reader mfd_aes_brute mfulc_des_brute fpga_compress cryptorf "${PM3_MAKE[@]}"
ls -l "$OUT" client/proxmark3 tools/mfc/card_reader/mfkey64 tools/mfc/card_only/nonce2key tools/mfd_aes_brute/mfd_aes_brute tools/mfulc_des_brute/mfulc_des_brute tools/fpga_compress/fpga_compress tools/cryptorf/sma_multi
