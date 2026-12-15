#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 PACKAGE_OUTPUT_DIR STAMP" >&2
  exit 2
fi
OUT_DIR=$1
STAMP=$2
if [[ ! "$STAMP" =~ ^[0-9]{8}\.[0-9]{4}$ ]]; then
  echo "invalid UTC package stamp: $STAMP" >&2
  exit 2
fi

declare -A packages=()
count=0
for directory in "$OUT_DIR/apr" "$OUT_DIR/apr-util" "$OUT_DIR/apache2"; do
  [ -d "$directory" ] || { echo "Missing package output directory: $directory" >&2; exit 1; }
  for deb in "$directory"/*.deb; do
    [ -f "$deb" ] || continue
    package=$(dpkg-deb -f "$deb" Package)
    version=$(dpkg-deb -f "$deb" Version)
    case "$version" in
      *"+amaxcz.$STAMP") ;;
      *) echo "Package $package has unexpected version $version (expected stamp $STAMP)" >&2; exit 1 ;;
    esac
    if [[ ${packages[$package]+present} ]]; then
      echo "Multiple package artifacts for $package: ${packages[$package]} and $deb" >&2
      exit 1
    fi
    packages[$package]=$deb
    ((count += 1))
  done
done

if [ "$count" -eq 0 ]; then
  echo "No Debian packages found under $OUT_DIR" >&2
  exit 1
fi

for package in apache2 apache2.2-bin apache2.2-common apache2-mpm-prefork \
               apache2-utils libapache2-mod-rpaf libapr1 libapr1-dev \
               libaprutil1 libaprutil1-dev; do
  if [[ ! ${packages[$package]+present} ]]; then
    echo "Required package artifact is missing: $package" >&2
    exit 1
  fi
done

echo "Verified $count package artifacts share the UTC stamp $STAMP."
