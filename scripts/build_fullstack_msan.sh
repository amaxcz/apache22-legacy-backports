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
BUILD_ROOT=${BUILD_ROOT:-/tmp/fullstack-msan-build}
mkdir -p "$BUILD_ROOT"
WORK_ROOT=$(mktemp -d "$BUILD_ROOT/run.XXXXXX")
trap 'rm -rf "$WORK_ROOT"' EXIT

# MemorySanitizer requires the entire linked C stack to be instrumented so
# uninitialized-value tracking does not trigger false positives from uninstrumented
# libraries or hand-written assembly (OpenSSL is therefore built with no-asm).
SAN_FLAGS="-O1 -g -fPIC -fno-omit-frame-pointer -fsanitize=memory -fsanitize-memory-track-origins=2"
export CC=clang
export CXX=clang++
export CFLAGS="$SAN_FLAGS"
export LDFLAGS="-fsanitize=memory -fsanitize-memory-track-origins=2"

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
  ./configure --prefix="$PREFIX/expat" --disable-shared --enable-static || {
    tail -n 60 config.log >&2 || true
    exit 77
  }
  make -j"$(nproc)"
  make install
}

build_apr() {
  dpkg-source -x "$TARBALL_DIR/apr_1.4.6-3+deb7u2.dsc" "$WORK_ROOT/apr"
  cd "$WORK_ROOT/apr"
  "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/apr" "$PWD"
  # MSan does not intercept raw syscall(SYS_getrandom, ...); unpoison the filled buffer.
  sed -i 's|#include <sys/syscall.h>|#include <sys/syscall.h>\n#include <sanitizer/msan_interface.h>|' misc/unix/rand.c
  sed -i 's|buf += gr;|__msan_unpoison(buf, (size_t)gr);\n                    buf += gr;|' misc/unix/rand.c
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
  # openssl-1.1.1-support.patch updates build/crypto.m4 (BN_init -> BN_new)
  # without regenerating configure; OpenSSL 1.1.1 removed BN_init.
  sed -i 's/BN_init/BN_new/g' configure
  # Upstream apr-util 1.4.1 typo in static-driver path (--disable-util-dso):
  # apr_crypto_init(pool) references undeclared 'params' in DRIVER_LOAD, and
  # driver.init expects 3 args (pool, params, result).
  sed -i 's/DRIVER_LOAD(\([^,]*,[^,]*,[^,]*\), params)/DRIVER_LOAD(\1, NULL)/g' crypto/apr_crypto.c
  sed -i 's/driver\.init(pool, params);/driver.init(pool, params, NULL);/g' crypto/apr_crypto.c
  LIBS="-ldl -lpthread" ./configure --prefix="$PREFIX/apr-util" --with-apr="$PREFIX/apr" \
    --with-crypto \
    --disable-util-dso \
    --with-expat="$PREFIX/expat" --with-openssl="$PREFIX/openssl" \
    --disable-shared --enable-static
  grep -q '^#define APU_HAVE_CRYPTO[[:space:]]\+1$' include/apu.h || {
    echo "APR-util crypto support was not enabled" >&2
    grep -n 'APU_HAVE_CRYPTO\|APU_HAVE_OPENSSL' include/apu.h >&2 || true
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
  MSAN_OPTIONS="halt_on_error=1:symbolize=1" "$WORK_ROOT/crypto-check/test_apr_crypto"
}

build_pcre() {
  tar -xzf "$TARBALL_DIR/pcre-8.45.tar.gz" -C "$WORK_ROOT"
  cd "$WORK_ROOT/pcre-8.45"
  ./configure --prefix="$PREFIX/pcre" --enable-static --disable-shared \
    --disable-cpp --enable-utf --enable-unicode-properties --disable-jit --disable-stack-for-recursion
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
  ./Configure linux-x86_64 --prefix="$PREFIX/openssl" --openssldir=/etc/ssl \
    no-asm no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp \
    -O1 -g -fPIC -fno-omit-frame-pointer -fsanitize=memory -fsanitize-memory-track-origins=2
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

echo "Full-stack Clang MSan httpd installed at $PREFIX/httpd"
