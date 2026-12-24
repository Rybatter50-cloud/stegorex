#!/usr/bin/env bash
# demo/run-demo.sh — one-command working demo for stegorex.
#
# Runs the stegorex detector over the committed clean-vs-stego sample pairs in
# demo/samples/ and checks that every clean file reads CLEAN and every stego
# file is caught (SUSPECTED-STEGO). Prints a table and exits non-zero if any
# expectation fails, so CI treats a regression as a failed build.
#
# Usage:
#   ./demo/run-demo.sh          # run the demo
#
# Requirements: stegorex on PATH (pipx install stegosaurus-rex), or a checkout
# with the package importable (python3 -m stegosaurus_rex.cli). None of the
# samples need the optional native tools (ffmpeg/exiftool/multimon-ng).

set -uo pipefail

cd "$(dirname "$0")/.." || exit 1   # repo root
SAMPLES="demo/samples"

# --- pick a runner -----------------------------------------------------------
if command -v stegorex >/dev/null 2>&1; then
  RUN=(stegorex)
elif python3 -c "import stegosaurus_rex.cli" >/dev/null 2>&1; then
  RUN=(python3 -m stegosaurus_rex.cli)
else
  echo "error: stegorex not found." >&2
  echo "       install it with 'pipx install stegosaurus-rex', or run from a" >&2
  echo "       checkout with the package importable." >&2
  exit 127
fi

# --- expected outcome per sample --------------------------------------------
# value = "<verdict keyword>:<exit code>". The verdict keyword is the gate;
# the exit code is reported alongside.
declare -A EXPECT=(
  [png-clean.png]="CLEAN:0"
  [png-lsb-stego.png]="SUSPECTED-STEGO:2"
  [jpeg-clean.jpg]="CLEAN:0"
  [jpeg-com-stego.jpg]="SUSPECTED-STEGO:2"
  [gif-clean.gif]="CLEAN:0"
  [gif-trail-stego.gif]="SUSPECTED-STEGO:2"
  [wav-clean.wav]="CLEAN:0"
  [wav-lsb-stego.wav]="SUSPECTED-STEGO:2"
  [text-clean.txt]="CLEAN:0"
  [text-zw-stego.txt]="SUSPECTED-STEGO:2"
)

# --- run ----------------------------------------------------------------------
pass=0; fail=0
printf "%-22s %-36s %-5s %s\n" "SAMPLE" "VERDICT" "EXIT" "CHECK"
printf "%-22s %-36s %-5s %s\n" "------" "-------" "----" "-----"
for f in "$SAMPLES"/*; do
  [ -f "$f" ] || continue
  name=$(basename "$f")
  want="${EXPECT[$name]-}"
  [ -n "$want" ] || continue   # skip anything not in the manifest

  out=$("${RUN[@]}" --no-progress "$f" 2>&1); code=$?
  verdict=$(printf "%s\n" "$out" | grep -m1 "File status:" | sed 's/File status:[[:space:]]*//')
  [ -n "$verdict" ] || verdict="(no verdict line — error?)"

  want_v="${want%%:*}"
  if printf "%s\n" "$verdict" | grep -q "$want_v"; then
    ok="PASS"; pass=$((pass+1))
  else
    ok="FAIL (wanted $want_v)"; fail=$((fail+1))
  fi
  printf "%-22s %-36s %-5s %s\n" "$name" "$verdict" "$code" "$ok"
done

echo
echo "passed: $pass   failed: $fail"
if [ "$fail" -gt 0 ]; then
  echo "demo: FAILED" >&2
  exit 1
fi
echo "demo: OK — every clean sample read CLEAN and every stego sample was caught."