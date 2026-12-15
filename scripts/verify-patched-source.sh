#!/bin/bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
tarballs=$(cd "$1" && pwd)
patched=$(cd "$2" && pwd)
expected=$(cat "$repo/patched-source.sha")
if [[ "$(git -C "$patched" rev-parse HEAD)" != "$expected" ]]; then
  echo "Expected patched-source revision $expected" >&2
  exit 1
fi

duplicates=$(awk '{print $2}' "$tarballs/SHA256SUMS" | sort | uniq -d)
if [[ -n "$duplicates" ]]; then
  printf 'Duplicate tarball checksum entries: %s\n' "$duplicates" >&2
  exit 1
fi
(cd "$tarballs" && sha256sum -c SHA256SUMS)

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
tar -xzf "$tarballs/apache2_2.2.22.orig.tar.gz" -C "$scratch"
tar -xzf "$tarballs/apache2_2.2.22-13+deb7u14.debian.tar.gz" -C "$scratch"
source_dir="$scratch/httpd-2.2.22"

apply_series() {
  local patch_dir=$1
  local patch_name
  while read -r patch_name; do
    case "$patch_name" in
      ''|'#'*) continue ;;
    esac
    patch --quiet --no-backup-if-mismatch --fuzz=0 -p1       -d "$source_dir" -i "$patch_dir/$patch_name"
  done < "$patch_dir/series"
}

apply_series "$scratch/debian/patches"
apply_series "$repo/patches/apache2"

# The published branch has its own root README and legacy patch backup files.
if [[ -f "$patched/README.md" ]]; then
  cp "$patched/README.md" "$source_dir/README.md"
fi
# Git trees do not record empty directories.
find "$source_dir" -type d -empty -delete
diff -qr --exclude=.git --exclude=mod_rewrite.c.orig --exclude=mod_ssl.c.orig --exclude=ssl_engine_init.c.orig --exclude=ssl_engine_kernel.c.orig --exclude=ssl_private.h.orig --exclude=core.c.orig --exclude=util.c.orig "$source_dir" "$patched"
printf 'The zero-fuzz patch series matches %s\n' "$expected"
