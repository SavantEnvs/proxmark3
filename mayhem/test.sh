#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# 1) Upstream's own offline suite, tools/pm3_tests.sh, on every host section upstream's
#    `make check` (CI's make jobs) runs: `client` (about 300 known-answer tests: each runs a client
#    command against traces/ or resources/, with no device, and greps its output) and the host
#    tools: fpga_compress, mfkey, staticnested, nonce2key, mf_nonce_brute, mfd_aes_brute,
#    mfulc_des_brute, cryptorf (known-answer key recoveries, the mfkey ones over common/crapto1).
#    `slow` tests are skipped, as upstream does by default, and the Python-support check is
#    `ignore` upstream (SKIPPYTHON=1). Left out: bootrom/armsrc/recovery (firmware images, need the
#    ARM cross toolchain; not fuzzed) and `common`, which tests resource files and the Python tools:
#    recover_pk.py needs the PyPI module sslcrypto, which an offline image cannot fetch. build.sh
#    built everything with the project's normal flags, at the paths the suite expects.
HOST_SECTIONS=(client fpga_compress mfkey staticnested nonce2key mf_nonce_brute mfd_aes_brute mfulc_des_brute cryptorf)
PM3="$SRC/client/proxmark3"
[ -x "$PM3" ] || { echo "missing $PM3 — mayhem/build.sh did not build the test client" >&2; emit_ctrf proxmark3-offline 0 1; exit 1; }
export HOME; HOME="$(mktemp -d)"   # the client writes ~/.proxmark3/preferences.json
log="$(mktemp)"
bash tools/pm3_tests.sh --clientbin "$PM3" "${HOST_SECTIONS[@]}" >"$log" 2>&1
rc=$?
cat "$log"
# Each test prints `<title>  [ OK ]`, `[ FAIL ]`, `[ SKIPPED ]` or `[ IGNORED ]` (colored); the
# suite stops at the first FAIL. The closing `Tests [ OK ]` line is the summary, not a test.
plain="$(sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -v '^Tests \[')"
passed=$(grep -c '\[ OK \]' <<<"$plain")
failed=$(grep -c '\[ FAIL \]' <<<"$plain")
skipped=$(grep -cE '\[ (SKIPPED|IGNORED) \]' <<<"$plain")
[ "$rc" -ne 0 ] && [ "$failed" -eq 0 ] && failed=1   # the suite failed without a FAIL line
[ "$passed" -ge 250 ] || { echo "FAIL pm3_tests.sh ran only $passed tests"; failed=$((failed + 1)); }
rm -f "$log"

# 2) Extra known-answer checks on the commands the fuzz targets drive, on files upstream ships
#    under traces/.
# check <name> <command line> <expected line (grep -F)>...
check() {
  local name="$1" cmd="$2"; shift 2
  local out; out="$("$PM3" --incognito -c "$cmd" 2>&1)"
  for want in "$@"; do
    if ! grep -qF -- "$want" <<<"$out"; then
      echo "FAIL $name: missing '$want'"; echo "$out" | tail -20
      failed=$((failed + 1)); return
    fi
  done
  echo "PASS $name"; passed=$((passed + 1))
}

check wiegand-h10301 "wiegand decode --raw 2006f623ae" \
  "[H10301  ] HID H10301 26-bit                FC: 123  CN: 4567  parity ( ok )" \
  "found 3 matching 26-bit formats"
check nfc-ndef-text "nfc decode -d 9101085402656e48656c6c6f5101085402656e576f726c64" "Hello" "World"
check asn1-sequence "data asn1 -d 300d06092a864886f70d0101010500" \
  "-- 30 [0D] 'SEQUENCE'" "1.2.840.113549.1.1.1" "-- 05 [00] 'NULL'"
check trace-14a "trace load -f traces/hf_14a_mfu.trace; trace list -1 -t 14a" \
  "Loaded 372 bytes from binary file" "|26(7)" "REQA" "|88  04  A8  1D  39"
check lf-em410x "data load -f traces/lf_EM4102-1.pm3; lf search -1" \
  "loaded 16000 samples" "EM 410x ID 010872E77C" "Unique TAG ID      : 80104EE73E"
check mf-view-bin "hf mf view -f traces/mifare/s50-empty.bin" \
  "Loaded 1024 bytes from binary file" \
  "|   0 | 01 A0 62 BD 7E 08 04 00 01 1B 8C C2 D5 10 7E 1D |"
check 14b-view-json "hf 14b view -f traces/hf-14b-D0021F673CB26556-dump.json" \
  "-------- SRI4K tag memory ---------" "  7/0x07 | 64 95 43 19 | 1 | d.C." "Key ID............. 954319"
check mfdes-selftest "hf mfdes view --selftest" "card serial number         2864434397  ( ok )" \
  "validity end date          2015-12-31  ( ok )"

rm -rf "$HOME"
emit_ctrf proxmark3-pm3_tests "$passed" "$failed" "$skipped"
