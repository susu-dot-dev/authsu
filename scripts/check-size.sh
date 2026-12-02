#!/usr/bin/env bash
# Fails if the production wasm is over budget or links a forbidden package.
# Does not build; `make size` supplies WASM and SIZE_REPORT. See docs/CI.md.
#
# Env: MAX_WASM_BYTES, TOP, WASM (unless WASM_BYTES is set), SIZE_REPORT,
# WASM_BYTES (overrides measuring WASM, to test the parser on a canned report).
set -euo pipefail
cd "$(dirname "$0")/.."

# A regression guard, raised deliberately in the PR that justifies it (docs/CI.md).
MAX_WASM_BYTES="${MAX_WASM_BYTES:-5000000}"
TOP="${TOP:-15}"

# Heavy packages absent from the baseline build, so a hit means something new
# pulled one in. Informational only; already-linked packages are omitted on purpose.
WATCH=(encoding/json database/sql crypto/tls log/slog)
FORBID=(testing net/http/httptest)

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

: "${SIZE_REPORT:?SIZE_REPORT is required (make size builds it)}"
cp "$SIZE_REPORT" "$tmp/size.txt"

if [ -n "${WASM_BYTES:-}" ]; then
  raw="$WASM_BYTES"
  gz="n/a"
else
  : "${WASM:?WASM is required (make size builds it)}"
  raw=$(stat -c %s "$WASM")
  gz=$(gzip -9 -c "$WASM" | wc -c)
fi

# "<flash> <import path>" per row, with the GOROOT prefix dropped.
awk -F'|' '
  NF == 3 && $3 !~ /package|---/ {
    split($2, a, " ")
    pkg = $3
    gsub(/^ +| +$/, "", pkg)
    sub(/^\/usr\/lib\/go\/src\//, "", pkg)
    sub(/^.*\/go\/src\//, "", pkg)
    if (pkg != "total") print a[1] "\t" pkg
  }' "$tmp/size.txt" >"$tmp/pkgs.txt"

echo "== production wasm size =="
printf "raw:    %9s bytes (budget %d)\n" "$raw" "$MAX_WASM_BYTES"
printf "gzip:   %9s bytes (informational)\n" "$gz"

echo
echo "== top $TOP packages by flash =="
sort -t "$(printf '\t')" -k1,1nr "$tmp/pkgs.txt" | head -n "$TOP" | awk -F'\t' '{printf "%9d  %s\n", $1, $2}'

echo
echo "== watched packages linked in =="
found=0
for p in "${WATCH[@]}"; do
  if awk -F'\t' -v p="$p" '$2 == p { f = 1 } END { exit !f }' "$tmp/pkgs.txt"; then
    echo "  linked: $p"
    found=1
  fi
done
[ "$found" -eq 1 ] || echo "  (none)"

fail=0
for p in "${FORBID[@]}"; do
  if awk -F'\t' -v p="$p" '$2 == p { f = 1 } END { exit !f }' "$tmp/pkgs.txt"; then
    echo "FAIL: test-only package linked into production build: $p" >&2
    fail=1
  fi
done

if [ "$raw" -gt "$MAX_WASM_BYTES" ]; then
  echo "FAIL: raw size $raw exceeds budget $MAX_WASM_BYTES" >&2
  fail=1
fi

if [ "$fail" -eq 0 ]; then
  echo
  echo "size ok"
fi
exit "$fail"
