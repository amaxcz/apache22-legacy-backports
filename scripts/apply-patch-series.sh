#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 PATCH_DIR SOURCE_DIR [SERIES_FILE]" >&2
  exit 2
fi

patch_dir=$(cd "$1" && pwd)
source_dir=$(cd "$2" && pwd)
series_name=${3:-series}
case "$series_name" in
  */*|..|.)
    echo "series file must be a name inside PATCH_DIR" >&2
    exit 2
    ;;
esac
series_file="$patch_dir/$series_name"
if [ ! -r "$series_file" ]; then
  echo "patch series is missing or unreadable: $series_file" >&2
  exit 1
fi

applied=0
while IFS= read -r patch_name || [ -n "$patch_name" ]; do
  patch_name=$(printf '%s' "$patch_name" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  case "$patch_name" in
    ''|\#*) continue ;;
    */*|..|.)
      echo "invalid patch entry in $series_file: $patch_name" >&2
      exit 1
      ;;
  esac
  patch_file="$patch_dir/$patch_name"
  if [ ! -f "$patch_file" ]; then
    echo "patch listed in $series_file does not exist: $patch_file" >&2
    exit 1
  fi
  echo "Applying $patch_name"
  patch --batch --forward --fuzz=0 -p1 -d "$source_dir" < "$patch_file"
  applied=$((applied + 1))
done < "$series_file"

if [ "$applied" -eq 0 ]; then
  echo "patch series is empty: $series_file" >&2
  exit 1
fi
echo "Applied $applied patches from $series_file"
