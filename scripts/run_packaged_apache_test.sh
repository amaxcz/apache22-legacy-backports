#!/bin/bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 SUITE REPO_DIR" >&2
  exit 2
fi

SUITE=$1
REPO_DIR=$2
case "$SUITE" in wheezy|precise) ;; *) echo "Unknown package suite: $SUITE" >&2; exit 2 ;; esac

HTTPD=/usr/lib/apache2/mpm-prefork/apache2
APXS=/usr/bin/apxs2
PREFIX=/tmp/apache-package-test-prefix
TESTS_DIR=/build/httpd-tests
APACHE_TEST_LIB=/build/apache-test-src/Apache-Test-1.43/lib
ARTIFACT_DIR="/build/test-artifacts/$SUITE"
OPENSSL=/opt/openssl-static/bin/openssl
PACKAGE_DIST=${APACHE_PACKAGE_DIST:-/build/dist}

echo "=== Install Apache-Test runtime prerequisites inside $SUITE chroot ==="
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  git login libdatetime-perl libfcgi-perl libhttp-dav-perl libio-socket-ip-perl \
  libio-socket-ssl-perl liblwp-protocol-https-perl libnet-ssleay-perl

echo "=== Install the matching prefork development package for apxs ==="
shopt -s nullglob
dev_packages=("$PACKAGE_DIST"/apache2/apache2-prefork-dev_*.deb)
if [ "${#dev_packages[@]}" -ne 1 ]; then
  echo "Expected one apache2-prefork-dev package in $PACKAGE_DIST, found ${#dev_packages[@]}" >&2
  exit 1
fi
dpkg -i "${dev_packages[0]}"

test -x "$HTTPD" || { echo "Missing packaged Apache binary: $HTTPD" >&2; exit 1; }
test -x "$APXS" || { echo "Missing packaged apxs: $APXS" >&2; exit 1; }
test -d "$APACHE_TEST_LIB" || { echo "Missing pinned Apache-Test library: $APACHE_TEST_LIB" >&2; exit 1; }
test -d "$TESTS_DIR/.git" || { echo "Missing checked out httpd-tests repository: $TESTS_DIR" >&2; exit 1; }
test -x "$OPENSSL" || { echo "Missing matching OpenSSL CLI: $OPENSSL" >&2; exit 1; }

rm -rf "$PREFIX"
mkdir -p "$PREFIX/bin" "$ARTIFACT_DIR"
ln -s "$HTTPD" "$PREFIX/bin/httpd"
ln -s "$APXS" "$PREFIX/bin/apxs"

echo "=== Run the complete Apache-Test suite against the installed $SUITE package ==="
APACHE_TEST_PERL5LIB="$APACHE_TEST_LIB" \
APACHE_TEST_OPENSSL_CMD="$OPENSSL" \
  timeout --signal=TERM --kill-after=30s 30m \
  bash "$REPO_DIR/scripts/run_httpd_tests.sh" \
    "$TESTS_DIR" "$PREFIX" "$ARTIFACT_DIR" package

echo "Apache-Test passed against the installed $SUITE production package"
