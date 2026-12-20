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
BUILD_ROOT=${BUILD_ROOT:-/tmp/fullstack-asan-build}
mkdir -p "$BUILD_ROOT"
WORK_ROOT=$(mktemp -d "$BUILD_ROOT/run.XXXXXX")
trap 'rm -rf "$WORK_ROOT"' EXIT
SAN_FLAGS="-O1 -g -fPIC -fno-omit-frame-pointer -fsanitize=address,undefined -fsanitize-address-use-after-scope -fno-sanitize-recover=all"
export CC=clang
export CFLAGS="$SAN_FLAGS"
export LDFLAGS="-fsanitize=address,undefined -fsanitize-address-use-after-scope -fno-sanitize-recover=all"

case "$PREFIX" in
  /|"") echo "refusing unsafe install prefix: $PREFIX" >&2; exit 2 ;;
esac
python3 - "$PREFIX" <<'PY_CLEAN'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY_CLEAN
mkdir -p "$PREFIX"
cd "$TARBALL_DIR"
sha256sum -c SHA256SUMS

build_expat() {
  tar -xzf "$TARBALL_DIR/expat-2.11.0.tar.gz" -C "$WORK_ROOT"
  cd "$WORK_ROOT/expat-2.11.0"
  "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/expat" "$PWD"
  ./configure --prefix="$PREFIX/expat" --disable-shared --enable-static
  make -j"$(nproc)"
  make install
}

build_apr() {
  dpkg-source -x "$TARBALL_DIR/apr_1.4.6-3+deb7u2.dsc" "$WORK_ROOT/apr"
  cd "$WORK_ROOT/apr"
  "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/apr" "$PWD"
  ac_cv_working_getaddrinfo=yes ac_cv_working_getnameinfo=yes \
    ac_cv_sizeof_off_t=8 ac_cv_sizeof_struct_iovec=16 ac_cv_sizeof_pid_t=4 ac_cv_struct_rlimit=yes \
    ./configure --prefix="$PREFIX/apr" --enable-threads --enable-pool-debug=yes \
      --disable-shared --enable-static
  make -j"$(nproc)"
  make install
  grep -q '^#define APR_HAVE_IPV6[[:space:]]\+1$' "$PREFIX/apr/include/apr-1/apr.h" || {
    echo "APR IPv6 support is required but missing from $PREFIX/apr" >&2
    exit 1
  }
}

build_aprutil() {
  dpkg-source -x "$TARBALL_DIR/apr-util_1.4.1-3+deb7u1.dsc" "$WORK_ROOT/apr-util"
  cd "$WORK_ROOT/apr-util"
  "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/apr-util" "$PWD"
  ./configure --prefix="$PREFIX/apr-util" --with-apr="$PREFIX/apr" \
    --with-crypto \
    --disable-util-dso \
    --with-expat="$PREFIX/expat" --with-openssl="$PREFIX/openssl" \
    --disable-shared --enable-static
  grep -q '^#define APU_HAVE_CRYPTO 1$' include/apu.h || {
    echo "APR-util crypto support was not enabled" >&2
    exit 1
  }
  grep -q '^#define APU_HAVE_OPENSSL 1$' include/apu.h || {
    echo "APR-util OpenSSL driver was not enabled" >&2
    exit 1
  }
  grep -q '^#define APU_DSO_BUILD 0$' include/apu.h || {
    echo "APR-util crypto driver is not configured for static linkage" >&2
    exit 1
  }
  make -j"$(nproc)"
  mkdir -p "$PREFIX/apr-util/build-1"
  make install installbuilddir="$PREFIX/apr-util/build-1"

  mkdir -p "$WORK_ROOT/crypto-check"
  clang $SAN_FLAGS \
    -I"$PREFIX/apr/include/apr-1" -I"$PREFIX/apr-util/include/apr-1" \
    "$REPO_DIR/scripts/test_apr_crypto.c" \
    -Wl,--start-group \
    "$PREFIX/apr-util/lib/libaprutil-1.a" "$PREFIX/apr/lib/libapr-1.a" \
    "$PREFIX/openssl/lib/libssl.a" "$PREFIX/openssl/lib/libcrypto.a" \
    "$PREFIX/zlib/lib/libz.a" "$PREFIX/expat/lib/libexpat.a" \
    -Wl,--end-group -ldl -lpthread \
    -o "$WORK_ROOT/crypto-check/test_apr_crypto"
  ASAN_OPTIONS=detect_leaks=1 "$WORK_ROOT/crypto-check/test_apr_crypto"
}

build_pcre() {
  tar -xzf "$TARBALL_DIR/pcre-8.45.tar.gz" -C "$WORK_ROOT"
  cd "$WORK_ROOT/pcre-8.45"
  ./configure --prefix="$PREFIX/pcre" --enable-static --disable-shared \
    --enable-utf --enable-unicode-properties --disable-jit --disable-stack-for-recursion
  make -j"$(nproc)"
  make install
}

build_zlib() {
  tar -xzf "$TARBALL_DIR/zlib-1.4.tar.gz" -C "$WORK_ROOT"
  cd "$WORK_ROOT/zlib-1.4"
  ./configure --prefix="$PREFIX/zlib" --static
  make -j"$(nproc)"
  make install
}

build_openssl() {
  tar -xzf "$TARBALL_DIR/openssl-1.1.1zh.tar.gz" -C "$WORK_ROOT"
  cd "$WORK_ROOT/openssl-1.1.1-1.1.1zh"
  "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/openssl" "$PWD"
  # OpenSSL 1.1.1's type-erased LHASH API casts typed callbacks to
  # OPENSSL_LH_HASHFUNC and invokes them through that generic signature.
  # Clang UBSan's function check rejects this intentional legacy ABI pattern.
  ./Configure linux-x86_64 --prefix="$PREFIX/openssl" --openssldir=/etc/ssl \
    no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp \
    enable-asan enable-ubsan -O1 -g -fPIC -fno-omit-frame-pointer \
    -fsanitize-address-use-after-scope -fno-sanitize=function -fno-sanitize-recover=all
  make -j"$(nproc)"
  make install_sw
}

build_expat
build_pcre
build_zlib
build_openssl
build_apr
build_aprutil

cp -a "$SOURCE_DIR" "$WORK_ROOT/httpd-src"
cd "$WORK_ROOT/httpd-src"
touch modules/ssl/ssl_expr_parse.c modules/ssl/ssl_expr_parse.h modules/ssl/ssl_expr_scan.c
export LIBS="${LIBS:-} -L$PREFIX/expat/lib -lexpat"
setarch x86_64 -R ./configure --prefix="$PREFIX/httpd" --with-mpm=prefork \
  --with-apr="$PREFIX/apr" --with-apr-util="$PREFIX/apr-util" \
  --with-pcre="$PREFIX/pcre" --with-z="$PREFIX/zlib" --with-ssl="$PREFIX/openssl" \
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
read -r -a RPAF_LDFLAGS <<< "$LDFLAGS"
clang -shared -fPIC "${RPAF_CFLAGS[@]}" "${RPAF_LDFLAGS[@]}" \
  -D_REENTRANT -D_GNU_SOURCE \
  -I"$PREFIX/httpd/include" -I"$PREFIX/apr/include/apr-1" -I"$PREFIX/apr/include/apr-1.0" \
  -I"$PREFIX/apr-util/include/apr-1" -I"$PREFIX/apr-util/include/apr-1.0" \
  -I"$PREFIX/expat/include" -o "$PREFIX/httpd/modules/mod_rpaf.so" mod_rpaf.c

echo "Full-stack Clang ASan/UBSan httpd installed at $PREFIX/httpd"
