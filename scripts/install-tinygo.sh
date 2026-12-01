#!/usr/bin/env bash
# Installs the pinned TinyGo (tools.env) into .tools/tinygo, for CI and Workers
# Builds. Linux amd64 only. See docs/CI.md.
#
# Cache the tarball, never the extracted tree: a tarball is re-verified against
# the pinned SHA-256 on every run, a tree cannot be.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck source=../tools.env
. ./tools.env

dest=".tools/tinygo"
marker=".tools/tinygo.sha256"
cache="${TINYGO_CACHE_DIR:-.tools/cache}"
file="tinygo${TINYGO_VERSION}.linux-amd64.tar.gz"
tarball="$cache/$file"

if [ -x "$dest/bin/tinygo" ] && [ -f "$marker" ] &&
  [ "$(cat "$marker")" = "$TINYGO_LINUX_AMD64_SHA256" ]; then
  echo "tinygo ${TINYGO_VERSION} already installed in $dest"
  exit 0
fi

verify() { echo "${TINYGO_LINUX_AMD64_SHA256}  $1" | sha256sum -c - >/dev/null 2>&1; }

mkdir -p "$cache"
if [ -f "$tarball" ] && verify "$tarball"; then
  echo "using cached $file (checksum verified)"
else
  [ ! -f "$tarball" ] || echo "cached $file failed its checksum; downloading again"
  part="$tarball.part"
  trap 'rm -f "$part"' EXIT
  curl -fsSL -o "$part" \
    "https://github.com/tinygo-org/tinygo/releases/download/v${TINYGO_VERSION}/${file}"
  echo "${TINYGO_LINUX_AMD64_SHA256}  $part" | sha256sum -c -
  mv "$part" "$tarball"
fi

rm -rf "$dest" "$marker"
mkdir -p .tools
tar -C .tools -xzf "$tarball"
echo "$TINYGO_LINUX_AMD64_SHA256" >"$marker"
"$dest/bin/tinygo" version
