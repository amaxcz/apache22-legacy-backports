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

conflicts=$(awk 'NR == 1 { sum[$2] = $1; next }
  $2 in sum && sum[$2] != $1 { print $2 }
  !($2 in sum) { sum[$2] = $1 }
' "$tarballs/SHA256SUMS")
if [[ -n "$conflicts" ]]; then
  printf 'Conflicting tarball checksum entries: %s\n' "$conflicts" >&2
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
  local target_dir=$2
  local patch_name
  while read -r patch_name; do
    case "$patch_name" in
      ''|'#'*) continue ;;
    esac
    if ! patch --quiet --batch --forward --no-backup-if-mismatch --fuzz=0 -p1 \
      -d "$target_dir" -i "$patch_dir/$patch_name"; then
      printf 'Failed to apply patch with zero fuzz: %s\n' "$patch_name" >&2
      return 1
    fi
  done < "$patch_dir/series"
}

apply_series "$scratch/debian/patches" "$source_dir"
apply_series "$repo/patches/apache2" "$source_dir"
# Normalize three legacy attribution lines before comparing the replay.
# The historical Debian archive uses ISO-8859-1; patched-source stores UTF-8.
for file in modules/aaa/mod_auth_digest.c modules/metadata/mod_version.c modules/proxy/mod_proxy_scgi.c; do
  iconv -f ISO-8859-1 -t UTF-8 "$source_dir/$file" > "$scratch/normalized-source"
  mv "$scratch/normalized-source" "$source_dir/$file"
done
# This APR fix is packaged independently and is not part of the Apache patch
# series, so apply it to the bundled APR copy for the exact-tree comparison.
patch --quiet --no-backup-if-mismatch --fuzz=0 -p1 \
  -d "$source_dir/srclib/apr" \
  -i "$repo/patches/apr/recvfrom-init-address.patch"

# Replay only the APR-util changes carried in the bundled reference tree.
for name in brigade-flatten-zero-length brigade-length-and-flatten-errors; do
  patch --quiet --no-backup-if-mismatch --fuzz=0 -p1 \
    -d "$source_dir/srclib/apr-util" \
    -i "$repo/patches/apr-util/$name.patch"
done

# The published branch has its own root README and legacy patch backup files.
if [[ -f "$patched/README.md" ]]; then
  cp "$patched/README.md" "$source_dir/README.md"
fi
# Git trees do not record empty directories.
find "$source_dir" -type d -empty -delete
diff -qr --exclude=.git "$source_dir" "$patched"
printf 'The zero-fuzz patch series matches %s\n' "$expected"
