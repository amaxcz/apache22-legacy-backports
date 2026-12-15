#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TARBALLS_DIR="${1:-/build/tarballs}"
STAMP="${BUILD_STAMP:-$(date -u +%Y%m%d.%H%M)}"
OUT_ROOT="${2:-/build/release-${STAMP}}"

if [[ ! "$STAMP" =~ ^[0-9]{8}\.[0-9]{4}$ ]]; then
  echo "BUILD_STAMP must use YYYYMMDD.HHMM in UTC: $STAMP" >&2
  exit 2
fi

if [ -e "$OUT_ROOT" ]; then
  echo "Output path already exists; choose a fresh path to avoid mixing package layers: $OUT_ROOT" >&2
  exit 2
fi

mkdir -p "$OUT_ROOT"
echo "Building complete Wheezy and Precise package layers with stamp $STAMP"
echo "Output: $OUT_ROOT"

BUILD_STAMP="$STAMP" "$SCRIPT_DIR/build_wheezy.sh" --stage packages \
  "$REPO_DIR" "$TARBALLS_DIR" "$OUT_ROOT/wheezy"
BUILD_STAMP="$STAMP" "$SCRIPT_DIR/build_precise.sh" --stage packages \
  "$REPO_DIR" "$TARBALLS_DIR" "$OUT_ROOT/precise"

echo "Package builds completed. Runtime verification was not run."
