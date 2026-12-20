#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 3 ]; then
  echo "usage: $0 REPO_DIR SOURCE_DIR PREFIX" >&2
  exit 2
fi
REPO_DIR=$(cd "$1" && pwd)
SOURCE_DIR=$(cd "$2" && pwd)
PREFIX=$3
TARBALL_DIR=${TARBALL_DIR:-$GITHUB_WORKSPACE/tarballs}
WORK_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/profile-httpd.XXXXXX")
trap 'rm -rf "$WORK_ROOT"' EXIT
export CC=gcc
export CFLAGS="-O1 -g2 -fno-omit-frame-pointer -Wall -Wextra -Wformat=2 -Wno-unused-parameter -Wno-sign-compare"
export LDFLAGS=""
APR=/opt/deep-static/vg/apr
APU=/opt/deep-static/vg/apr-util
EXPAT=/opt/deep-static/vg/expat
APU_CONFIG="$APU/bin/apu-1-config"
if [ ! -r "$APU_CONFIG" ]; then
  echo "APR-util configuration tool is missing or unreadable: $APU_CONFIG" >&2
  exit 1
fi
APU_VERSION=$(sh "$APU_CONFIG" --version)
if ! [[ "$APU_VERSION" =~ ^([0-9]+)\.([0-9]+)\.[0-9]+$ ]]; then
  echo "Cannot parse APR-util version from $APU_CONFIG: $APU_VERSION" >&2
  exit 1
fi
APU_MAJOR=${BASH_REMATCH[1]}
APU_MINOR=${BASH_REMATCH[2]}
if \
  [ "$APU_MAJOR" -lt 1 ] || { [ "$APU_MAJOR" -eq 1 ] && [ "$APU_MINOR" -lt 2 ]; }; then
  echo "APR-util 1.2.0 or later is required; found $APU_VERSION" >&2
  exit 1
fi
# Apache 2.2's legacy configure probe cannot detect this installed APR-util
# reliably; validate the installed config tool above and seed the cache result.
export CPPFLAGS="-I$APU/include/apr-1 ${CPPFLAGS:-}"
export ap_cv_apuver12=yes

rm -rf "$PREFIX"
mkdir -p "$PREFIX"
cp -a "$SOURCE_DIR" "$WORK_ROOT/httpd-src"
cd "$WORK_ROOT/httpd-src"
touch modules/ssl/ssl_expr_parse.c modules/ssl/ssl_expr_parse.h modules/ssl/ssl_expr_scan.c
export LIBS="${LIBS:-} -L$EXPAT/lib -lexpat"
setarch x86_64 -R ./configure --prefix="$PREFIX" --with-mpm=prefork \
  --with-apr="$APR" --with-apr-util="$APU" --with-pcre=/opt/san-static/pcre \
  --with-z=/opt/san-static/zlib --with-ssl=/opt/san-static/openssl \
  --enable-so --enable-modules=all --enable-mods-shared=none --enable-ssl \
  --enable-proxy --enable-proxy-http --enable-proxy-ajp --enable-proxy-balancer \
  --enable-cache --enable-mem-cache --enable-disk-cache --enable-headers \
  --enable-deflate --enable-dav --enable-dav-fs --enable-cgi \
  --enable-usertrack --enable-unique-id --enable-substitute --enable-rewrite
make -j"$(nproc)"
make install

mkdir -p "$WORK_ROOT/rpaf"
tar -xzf "$TARBALL_DIR/mod_rpaf-0.8.4.tar.gz" -C "$WORK_ROOT/rpaf"
cd "$WORK_ROOT/rpaf/mod_rpaf-0.8.4"
"$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/mod_rpaf" "$PWD"
read -r -a RPAF_CFLAGS <<< "$CFLAGS"
gcc -shared -fPIC "${RPAF_CFLAGS[@]}" -D_REENTRANT -D_GNU_SOURCE \
  -I"$PREFIX/include" -I"$APR/include/apr-1" -I"$APR/include/apr-1.0" \
  -I"$APU/include/apr-1" -I"$APU/include/apr-1.0" -I"$EXPAT/include" \
  -o "$PREFIX/modules/mod_rpaf.so" mod_rpaf.c
