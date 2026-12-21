#!/bin/bash
set -euo pipefail

STAGE="all"
if [ "${1:-}" = "--stage" ]; then
  STAGE="${2:?missing stage}"
  shift 2
fi

REPO_DIR="${1:-/build/repo}"
TARBALLS_DIR="${2:-/build/tarballs}"
OUT_DIR="${3:-/build/dist}"
STAMP="${BUILD_STAMP:-$(date -u +%Y%m%d.%H%M)}"
if [[ ! "$STAMP" =~ ^[0-9]{8}\.[0-9]{4}$ ]]; then
  echo "BUILD_STAMP must use YYYYMMDD.HHMM in UTC: $STAMP" >&2
  exit 2
fi
NPROC="$(nproc 2>/dev/null || echo 2)"

COMMON_FLAGS="-O2 -fPIC -fvisibility=hidden -fstack-protector --param=ssp-buffer-size=4 -D_FORTIFY_SOURCE=2"

mkdir -p /tmp/build "$OUT_DIR/apr" "$OUT_DIR/apr-util" "$OUT_DIR/apache2"

verify_tarballs() {
  echo "=== Verifying source tarballs ==="
  (cd "$TARBALLS_DIR" && sha256sum -c SHA256SUMS)
}

package_deb() {
  local dir=$1 wanted=$2 file package found=""
  for file in "$dir"/*.deb; do
    [ -f "$file" ] || continue
    package=$(dpkg-deb -f "$file" Package)
    [ "$package" = "$wanted" ] || continue
    if [ -n "$found" ]; then
      echo "Multiple artifacts for package $wanted in $dir" >&2
      return 1
    fi
    found=$file
  done
  if [ -z "$found" ]; then
    echo "Missing artifact for package $wanted in $dir" >&2
    return 1
  fi
  printf '%s\n' "$found"
}

run_static() {
  verify_tarballs

  echo "=== Building /opt/expat-static (2.11.0 + patches) ==="
  rm -rf /tmp/build/expat-2.11.0
  tar -xzf "$TARBALLS_DIR/expat-2.11.0.tar.gz" -C /tmp/build
  (
    cd /tmp/build/expat-2.11.0
    "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/expat" "$PWD"
    ./configure --prefix=/opt/expat-static --enable-static --disable-shared \
      --without-xmlwf --without-examples --without-tests \
      CFLAGS="$COMMON_FLAGS -std=gnu99" CPPFLAGS="-DXML_DEV_URANDOM -D_FORTIFY_SOURCE=2"
    make -j"$NPROC"
    make install
  )

  echo "=== Building /opt/pcre-static (8.45) ==="
  rm -rf /tmp/build/pcre-8.45
  tar -xzf "$TARBALLS_DIR/pcre-8.45.tar.gz" -C /tmp/build
  (
    cd /tmp/build/pcre-8.45
    ./configure --prefix=/opt/pcre-static --enable-static --disable-shared \
      --enable-utf --enable-unicode-properties --disable-jit --disable-stack-for-recursion \
      CFLAGS="$COMMON_FLAGS"
    make -j"$NPROC"
    make install
  )

  echo "=== Building /opt/zlib-static (1.4) ==="
  rm -rf /tmp/build/zlib-1.4
  tar -xzf "$TARBALLS_DIR/zlib-1.4.tar.gz" -C /tmp/build
  (
    cd /tmp/build/zlib-1.4
    CFLAGS="$COMMON_FLAGS -std=gnu99" ./configure --prefix=/opt/zlib-static --static
    make -j"$NPROC"
    make install
  )

  echo "=== Building /opt/openssl-static (1.1.1zh + patches) ==="
  rm -rf /tmp/build/openssl-1.1.1-1.1.1zh
  tar -xzf "$TARBALLS_DIR/openssl-1.1.1zh.tar.gz" -C /tmp/build
  (
    cd /tmp/build/openssl-1.1.1-1.1.1zh
    "$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/openssl" "$PWD"
    ./Configure linux-x86_64 no-shared no-dso \
      no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp \
      --prefix=/opt/openssl-static --openssldir=/etc/ssl $COMMON_FLAGS
    make -j"$NPROC"
    make install_sw
  )
}

run_apr() {
  verify_tarballs
  echo "=== Building apr (1.4.6-3+deb7u2+amaxcz.$STAMP) ==="
  rm -rf /tmp/build/apr-work
  mkdir -p /tmp/build/apr-work
  cp "$TARBALLS_DIR"/apr_1.4.6.orig.tar.gz \
     "$TARBALLS_DIR"/apr_1.4.6-3+deb7u2.debian.tar.gz \
     "$TARBALLS_DIR"/apr_1.4.6-3+deb7u2.dsc \
     /tmp/build/apr-work/
  (
    cd /tmp/build/apr-work
    dpkg-source -x apr_1.4.6-3+deb7u2.dsc src
    cd src
    patch -p1 --fuzz=0 < "$REPO_DIR/packaging/wheezy/apr-debian-rules.patch"
    cp "$REPO_DIR"/patches/apr/*.patch debian/patches/
    cat "$REPO_DIR/patches/apr/series" >> debian/patches/series
    python "$REPO_DIR/scripts/prepend_debian_changelog.py" debian/changelog "$STAMP" "$(date -R)" <<'EOF'
apr (1.4.6-3+deb7u2+amaxcz.@STAMP@) wheezy; urgency=low

  * Security backport (CVE-2023-49582), allocator locking, portable offsetof,
    unsigned table-index shifts, SYS_getrandom fallback, Full RELRO + SSP.

 -- Aleksey Maximov <amaxcz@gmail.com>  @DATE@

EOF
    dpkg-buildpackage -us -uc -b -j"$NPROC" 2>&1 | tee "$OUT_DIR/apr-build.log"
  )
  cp /tmp/build/apr-work/*.deb /tmp/build/apr-work/*.changes "$OUT_DIR/apr/"

  echo "=== Installing rebuilt libapr1 for apr-util and apache2 builds ==="
  dpkg -i "$OUT_DIR"/apr/libapr1_1.4.6-*.deb \
          "$OUT_DIR"/apr/libapr1-dev_1.4.6-*.deb
}

run_apr_util() {
  verify_tarballs
  echo "=== Building apr-util (1.4.1-3+deb7u1+amaxcz.$STAMP) ==="
  rm -rf /tmp/build/apr-util-work
  mkdir -p /tmp/build/apr-util-work
  cp "$TARBALLS_DIR"/apr-util_1.4.1* /tmp/build/apr-util-work/
  (
    cd /tmp/build/apr-util-work
    dpkg-source -x apr-util_1.4.1-3+deb7u1.dsc src
    cd src
    patch -p1 --fuzz=0 < "$REPO_DIR/packaging/wheezy/apr-util-debian-rules.patch"
    cp "$REPO_DIR"/patches/apr-util/*.patch debian/patches/
    cat "$REPO_DIR/patches/apr-util/series" >> debian/patches/series
    python "$REPO_DIR/scripts/prepend_debian_changelog.py" debian/changelog "$STAMP" "$(date -R)" <<'EOF'
apr-util (1.4.1-3+deb7u1+amaxcz.@STAMP@) wheezy; urgency=low

  * Security backports (CVE-2022-25147, CVE-2025-49506, CVE-2026-32327,
    CVE-2026-34502), static expat 2.11.0 / OpenSSL 1.1.1zh (+6 backports),
    empty-bucket memcpy guard, Full RELRO.

 -- Aleksey Maximov <amaxcz@gmail.com>  @DATE@

EOF
    dpkg-buildpackage -us -uc -b -j"$NPROC" 2>&1 | tee "$OUT_DIR/apr-util-build.log"
  )
  cp /tmp/build/apr-util-work/*.deb /tmp/build/apr-util-work/*.changes "$OUT_DIR/apr-util/"

  echo "=== Installing rebuilt libaprutil1 for apache2 build ==="
  dpkg -i "$OUT_DIR"/apr-util/libaprutil1_1.4.1-*.deb \
          "$OUT_DIR"/apr-util/libaprutil1-dev_1.4.1-*.deb \
          "$OUT_DIR"/apr-util/libaprutil1-ldap_1.4.1-*.deb \
          "$OUT_DIR"/apr-util/libaprutil1-dbd-sqlite3_1.4.1-*.deb
}

run_apache2() {
  verify_tarballs
  echo "=== Building apache2 (2.2.22-20+amaxcz.$STAMP) ==="
  rm -rf /tmp/build/apache2-work
  mkdir -p /tmp/build/apache2-work
  cp "$TARBALLS_DIR"/apache2_2.2.22.orig.tar.gz \
     "$TARBALLS_DIR"/apache2_2.2.22-13+deb7u14.debian.tar.gz \
     "$TARBALLS_DIR"/apache2_2.2.22-13+deb7u14.dsc \
     /tmp/build/apache2-work/
  (
    cd /tmp/build/apache2-work
    dpkg-source -x apache2_2.2.22-13+deb7u14.dsc src
    cd src
    cp "$REPO_DIR/packaging/mpm-itk-audit-fixes.patch" debian/mpm-itk/patches/12-project-audit-fixes.patch
    if ! grep -qxF "12-project-audit-fixes.patch" debian/mpm-itk/patches/series; then
      echo "12-project-audit-fixes.patch" >> debian/mpm-itk/patches/series
    fi
    patch -p1 --fuzz=0 < "$REPO_DIR/packaging/wheezy/apache2-debian-rules.patch"
    cp "$REPO_DIR"/patches/apache2/*.patch debian/patches/
    cat "$REPO_DIR/patches/apache2/series" >> debian/patches/series
    patch -p1 --fuzz=0 < "$REPO_DIR/packaging/apache2-htcacheclean-init.patch"
    patch -p1 --fuzz=0 < "$REPO_DIR/packaging/apache2-htcacheclean-cron.patch"

    python "$REPO_DIR/scripts/prepend_debian_changelog.py" debian/changelog "$STAMP" "$(date -R)" <<'EOF'
apache2 (2.2.22-20+amaxcz.@STAMP@) wheezy; urgency=low

  * Security backports (CVE-2026-130902, CVE-2026-140065, PCRE ReDoS
    limits), static PCRE 8.45 / zlib 1.4 / OpenSSL 1.1.1zh, Full RELRO + SSP.

 -- Aleksey Maximov <amaxcz@gmail.com>  @DATE@

EOF
    if ! dpkg-buildpackage -us -uc -b -j"$NPROC" > /tmp/build/apache2-build.log 2>&1; then
      mkdir -p "$OUT_DIR/../test-artifacts/wheezy"
      cp /tmp/build/apache2-build.log "$OUT_DIR/../test-artifacts/wheezy/apache2-build-failed.log"
      tail -n 200 /tmp/build/apache2-build.log
      exit 1
    fi
  )
  cp /tmp/build/apache2-work/*.deb /tmp/build/apache2-work/*.changes "$OUT_DIR/apache2/"
  cp /tmp/build/apache2-build.log "$OUT_DIR/"
  sh "$REPO_DIR/scripts/build_mod_rpaf.sh" wheezy "$STAMP" "$TARBALLS_DIR" "$REPO_DIR" "$OUT_DIR"
}

run_verify() {
  sh "$REPO_DIR/scripts/verify-static-headers.sh"
  bash "$REPO_DIR/scripts/verify_package_stack.sh" "$OUT_DIR" "$STAMP"
  echo "=== Verifying built packages ==="
  if grep -E '\.[chyl]:[0-9]+:.*warning:' "$OUT_DIR/apache2-build.log" | grep -v 'lex\.ssl_expr_yy\.c'; then
    echo "ERROR: unexpected C compiler warnings found"
    exit 1
  fi

  AP2_DEB=$(package_deb "$OUT_DIR/apache2" apache2)
  AP2_BIN_DEB=$(package_deb "$OUT_DIR/apache2" apache2.2-bin)
  APU_DEB=$(package_deb "$OUT_DIR/apr-util" libaprutil1)
  AP2_VER="$(dpkg-deb -f "$AP2_DEB" Version)"
  dpkg --compare-versions "$AP2_VER" gt "2.2.22-13+deb7u14"

  APR_DEB=$(package_deb "$OUT_DIR/apr" libapr1)
  APR_VER="$(dpkg-deb -f "$APR_DEB" Version)"
  dpkg --compare-versions "$APR_VER" gt "1.4.6-3+deb7u2"

  APU_DEPS="$(dpkg-deb -f "$APU_DEB" Depends)"
  echo "libaprutil1 Depends: $APU_DEPS"
  if echo "$APU_DEPS" | grep -qE 'libexpat1|libssl1\.0\.0'; then
    echo "ERROR: forbidden dynamic dependency in libaprutil1"
    exit 1
  fi

  (
    test_dir=$(mktemp -d)
    trap 'rm -rf "$test_dir"' EXIT
    gcc -Wall -Werror -I/usr/include/apr-1.0 "$REPO_DIR/scripts/test_apr_crypto.c" \
      -laprutil-1 -lapr-1 -o "$test_dir/test-apr-crypto"
    "$test_dir/test-apr-crypto"
  )

  AP2_DEPS="$(dpkg-deb -f "$AP2_BIN_DEB" Depends)"
  echo "apache2.2-bin Depends: $AP2_DEPS"
  if echo "$AP2_DEPS" | grep -qE 'libpcre3|zlib1g|libssl1\.0\.0|libexpat1'; then
    echo "ERROR: forbidden dynamic dependency in apache2.2-bin"
    exit 1
  fi

  dpkg -i "$OUT_DIR"/apr/libapr1_*.deb "$OUT_DIR"/apr/libapr1-dev_*.deb
  dpkg -i "$OUT_DIR"/apr-util/libaprutil1_*.deb \
          "$OUT_DIR"/apr-util/libaprutil1-dev_*.deb
  dpkg -i "$OUT_DIR"/apache2/apache2.2-bin_2.2.22-*.deb
  dpkg -i "$OUT_DIR"/apache2/apache2-utils_2.2.22-*.deb
  dpkg -i "$OUT_DIR"/apache2/apache2.2-common_2.2.22-*.deb \
          "$OUT_DIR"/apache2/apache2-mpm-prefork_2.2.22-*.deb \
          "$OUT_DIR"/apache2/apache2_2.2.22-*.deb \
          "$OUT_DIR"/apache2/libapache2-mod-rpaf_*.deb


  BIN=/usr/lib/apache2/mpm-prefork/apache2
  MODSSL=/usr/lib/apache2/modules/mod_ssl.so
  MODDEF=/usr/lib/apache2/modules/mod_deflate.so
  MODRPAF=/usr/lib/apache2/modules/mod_rpaf.so

  readelf -d "$BIN" | grep -q BIND_NOW
  readelf -d "$MODSSL" | grep -q BIND_NOW
  readelf -d "$MODRPAF" | grep -q BIND_NOW
  rm -rf /tmp/deb-verify
  mkdir -p /tmp/deb-verify
  for d in "$OUT_DIR"/apache2/*.deb "$OUT_DIR"/apr-util/*.deb "$OUT_DIR"/apr/*.deb; do
    [ -f "$d" ] || continue
    dpkg-deb -x "$d" /tmp/deb-verify
  done
  grep -qE '^#define[[:space:]]+MODULE_MAGIC_NUMBER_MAJOR[[:space:]]+20051115([[:space:]]|$)' /tmp/deb-verify/usr/include/apache2/ap_mmn.h
  REQ_REC_SHA="$(sed -n '/^struct request_rec {/,/^};/p' /tmp/deb-verify/usr/include/apache2/httpd.h | sha256sum | awk '{print $1}')"
  if [ "$REQ_REC_SHA" != "b9b935bf1876308d9ed4ee2687b301c9a635c7b7fdb3c0672b0b0681be9325d2" ]; then
    echo "ERROR: struct request_rec layout changed ($REQ_REC_SHA)"
    exit 1
  fi
  ELF_COUNT=0
  while IFS= read -r b; do
    readelf -h "$b" 2>/dev/null | grep -qE 'Type:[[:space:]]+(EXEC|DYN)' || continue
    ELF_COUNT=$((ELF_COUNT + 1))
    if ! readelf -d "$b" | grep -q BIND_NOW; then
      echo "ERROR: missing BIND_NOW (Full RELRO) in $b"
      exit 1
    fi
    if readelf -l "$b" | grep -A1 GNU_STACK | grep -q 'RWE'; then
      echo "ERROR: executable GNU_STACK in $b"
      exit 1
    fi
    case "$(basename "$b")" in
      mod_ldap.so|mod_authnz_ldap.so|apr_ldap-1.so|apr_dbd_mysql-1.so|apr_dbd_pgsql-1.so|apr_dbd_freetds-1.so|apr_dbd_odbc-1.so) ;;
      *)
        if readelf -d "$b" | grep NEEDED | grep -qE 'lib(ssl|crypto|pcre|z\.|expat)'; then
          echo "ERROR: unexpected direct NEEDED lib in $b"
          exit 1
        fi
        if ldd "$b" 2>/dev/null | grep -qE '=>.*(ssl|crypto|pcre|libz|expat)'; then
          echo "ERROR: unexpected dynamic lib link in $b"
          exit 1
        fi
        ;;
    esac
    # deflate_module is Apache's DSO registration symbol.
    leaked_symbols="$(nm -D --defined-only "$b" 2>/dev/null |
      awk '$NF != "deflate_module" && $NF ~ /^(pcre_|SSL_|TLS_|OPENSSL_|EVP_|CRYPTO_|X509_|ASN1_|BIO_|BN_|EC_|RSA_|PEM_|RAND_|deflate|inflate|zlib|XML_)/')"
    if [ -n "$leaked_symbols" ]; then
      printf 'ERROR: static library symbol leak in %s\n%s\n' "$b" "$leaked_symbols"
      exit 1
    fi
  done << EOF
$(find /tmp/deb-verify -path '/tmp/deb-verify/usr/lib/debug' -prune -o -type f -print)
EOF
  echo "Verified $ELF_COUNT ELF binaries/modules across all .deb packages"
  rm -rf /tmp/deb-verify

  for mpm in prefork worker event itk; do
    B="/usr/lib/apache2/mpm-${mpm}/apache2"
    "$B" -V | grep -E "Server version|Server MPM"
    APACHE_RUN_USER=www-data APACHE_RUN_GROUP=www-data APACHE_PID_FILE=/var/run/apache2.pid \
      APACHE_RUN_DIR=/var/run/apache2 APACHE_LOCK_DIR=/var/lock/apache2 APACHE_LOG_DIR=/var/log/apache2 \
      "$B" -t -f /etc/apache2/apache2.conf
  done

  echo "=== Live HTTP request through each packaged MPM in Wheezy ==="
  bash "$REPO_DIR/scripts/test_mpm_http.sh" /usr/lib/apache2/modules

  DSO_SSL_CONF=$(mktemp)
  cat > "$DSO_SSL_CONF" <<EOF
ServerRoot /etc/apache2
PidFile /tmp/apache2-modssl-configtest.pid
Listen 127.0.0.1:18088
ServerName localhost
User www-data
Group www-data
LoadModule ssl_module "$MODSSL"
EOF
  APACHE_RUN_USER=www-data APACHE_RUN_GROUP=www-data APACHE_PID_FILE=/tmp/apache2-modssl-configtest.pid \
    APACHE_RUN_DIR=/var/run/apache2 APACHE_LOCK_DIR=/var/lock/apache2 APACHE_LOG_DIR=/var/log/apache2 \
    "$BIN" -t -f "$DSO_SSL_CONF"
  rm -f "$DSO_SSL_CONF"

  echo "=== Live shared mod_ssl HTTPS/graceful/worker-recycling regression in Wheezy chroot ==="
  bash "$REPO_DIR/scripts/test_mod_ssl_runtime.sh" "$BIN" "$MODSSL" \
    /usr/lib/apache2/modules/mod_authz_host.so /opt/openssl-static/bin/openssl

  echo "=== htcacheclean cron user-selection regression in Wheezy chroot ==="
  bash "$REPO_DIR/scripts/test_htcacheclean_cron.sh"

  echo "=== Runtime HTTP smoke test in Wheezy chroot ==="
  service apache2 start
  trap 'service apache2 stop || true' EXIT
  python -c "import urllib2; r = urllib2.urlopen('http://127.0.0.1/', timeout=10); print('HTTP_STATUS:', r.getcode()); assert r.getcode() == 200"

  echo "ALL CHECKS PASSED"
}

case "$STAGE" in
  static)   run_static ;;
  apr)      run_apr ;;
  apr-util) run_apr_util ;;
  apache2)  run_apache2 ;;
  apache-test) bash "$REPO_DIR/scripts/run_packaged_apache_test.sh" wheezy "$REPO_DIR" ;;
  packages) run_static; run_apr; run_apr_util; run_apache2 ;;
  verify)   run_verify ;;
  all)      run_static; run_apr; run_apr_util; run_apache2; run_verify ;;
  *)        echo "Unknown stage: $STAGE" >&2; exit 1 ;;
esac
