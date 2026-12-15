#!/bin/sh
set -eu

if [ "$#" -ne 5 ]; then
  echo "usage: $0 SUITE STAMP TARBALLS_DIR REPO_DIR OUTPUT_DIR" >&2
  exit 2
fi

SUITE="$1"
STAMP="$2"
TARBALLS_DIR="$3"
REPO_DIR="$4"
OUT_DIR="$5"

case "$SUITE" in
  wheezy)  RPAF_VER="0.8.4-2+amaxcz.${STAMP}" ;;
  precise) RPAF_VER="0.8.4-1+amaxcz.${STAMP}" ;;
  *)       echo "Unsupported suite: $SUITE" >&2; exit 2 ;;
esac

STAMP_DATE=${STAMP%%.*}
STAMP_TIME=${STAMP#*.}
if [ "${#STAMP}" -ne 13 ] || [ "${#STAMP_DATE}" -ne 8 ] ||
   [ "${#STAMP_TIME}" -ne 4 ] || [ "$STAMP" = "$STAMP_DATE" ]; then
  echo "STAMP must use YYYYMMDD.HHMM in UTC: $STAMP" >&2
  exit 2
fi
case "$STAMP_DATE$STAMP_TIME" in
  *[!0-9]*) echo "STAMP must use YYYYMMDD.HHMM in UTC: $STAMP" >&2; exit 2 ;;
esac

echo "=== Building libapache2-mod-rpaf (${RPAF_VER}) for ${SUITE} ==="
(cd "$TARBALLS_DIR" && sha256sum -c SHA256SUMS)

# Install in dependency order for the legacy dpkg in Wheezy and Precise.
dpkg -i "$OUT_DIR"/apache2/apache2.2-bin_2.2.22-*.deb
dpkg -i "$OUT_DIR"/apache2/apache2-utils_2.2.22-*.deb
dpkg -i "$OUT_DIR"/apache2/apache2.2-common_2.2.22-*.deb \
        "$OUT_DIR"/apache2/apache2-prefork-dev_2.2.22-*.deb
DEBIAN_FRONTEND=noninteractive apt-get install -f -y --no-install-recommends

rm -rf /tmp/build/mod_rpaf-work
mkdir -p /tmp/build/mod_rpaf-work
tar -xzf "$TARBALLS_DIR/mod_rpaf-0.8.4.tar.gz" -C /tmp/build/mod_rpaf-work

cd /tmp/build/mod_rpaf-work/mod_rpaf-0.8.4
"$REPO_DIR/scripts/apply-patch-series.sh" "$REPO_DIR/patches/mod_rpaf" "$PWD"

apxs2 -c \
  -Wc,"-O2 -fstack-protector --param=ssp-buffer-size=4 -D_FORTIFY_SOURCE=2 -Wall -Werror=format-security" \
  -Wl,"-Wl,-z,relro -Wl,-z,now" \
  mod_rpaf.c

MOD_SO=".libs/mod_rpaf.so"
[ -f "$MOD_SO" ] || MOD_SO="mod_rpaf.so"
strip --strip-unneeded "$MOD_SO"
readelf -d "$MOD_SO" | grep -q BIND_NOW

PKG="/tmp/build/mod_rpaf-work/pkg"
mkdir -p "$PKG/DEBIAN" \
         "$PKG/usr/lib/apache2/modules" \
         "$PKG/etc/apache2/mods-available" \
         "$PKG/usr/share/doc/libapache2-mod-rpaf"

install -m 0644 "$MOD_SO" "$PKG/usr/lib/apache2/modules/mod_rpaf.so"

cat > "$PKG/etc/apache2/mods-available/rpaf.load" << 'EOF'
LoadModule rpaf_module /usr/lib/apache2/modules/mod_rpaf.so
EOF

cat > "$PKG/etc/apache2/mods-available/rpaf.conf" << 'EOF'
<IfModule rpaf_module>
    RPAF_Enable             On
    RPAF_SetHostName        Off
    RPAF_ProxyIPs           127.0.0.1 ::1
    # Change to the header your reverse proxy sets (default: X-Forwarded-For)
    RPAF_Header             X-Forwarded-For
</IfModule>
EOF

install -m 0644 README.md "$PKG/usr/share/doc/libapache2-mod-rpaf/README.md"
install -m 0644 CHANGES "$PKG/usr/share/doc/libapache2-mod-rpaf/changelog"
gzip -9n "$PKG/usr/share/doc/libapache2-mod-rpaf/changelog"

cat > "$PKG/DEBIAN/conffiles" << 'EOF'
/etc/apache2/mods-available/rpaf.conf
/etc/apache2/mods-available/rpaf.load
EOF

cat > "$PKG/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    if [ -e /usr/share/apache2/apache2-maintscript-helper ]; then
        . /usr/share/apache2/apache2-maintscript-helper
        apache2_invoke enmod rpaf
    elif which a2enmod >/dev/null 2>&1; then
        a2enmod -q rpaf || true
    fi
fi
exit 0
EOF
chmod 0755 "$PKG/DEBIAN/postinst"

cat > "$PKG/DEBIAN/prerm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if [ -e /usr/share/apache2/apache2-maintscript-helper ]; then
        . /usr/share/apache2/apache2-maintscript-helper
        apache2_invoke dismod rpaf
    elif which a2dismod >/dev/null 2>&1; then
        a2dismod -q -f rpaf || true
    fi
fi
exit 0
EOF
chmod 0755 "$PKG/DEBIAN/prerm"

SIZE_KB=$(du -sk "$PKG" | awk '{print $1}')
cat > "$PKG/DEBIAN/control" << EOF
Package: libapache2-mod-rpaf
Version: ${RPAF_VER}
Architecture: amd64
Maintainer: Aleksey Maximov <amaxcz@users.noreply.github.com>
Installed-Size: ${SIZE_KB}
Depends: libc6 (>= 2.4), apache2.2-common (>= 2.2.22)
Section: httpd
Priority: extra
Homepage: https://github.com/gnif/mod_rpaf
Description: module for Apache2 which takes the last IP from the 'X-Forwarded-For' header
 mod_rpaf is a reverse proxy add forward module for Apache 2.2.
 This hardened 0.8.4 build supports CIDR proxy lists, IPv6, X-Forwarded-Proto
 HTTPS detection, and backward-compatible 0.6 directive aliases.
EOF

OUT_DEB="$OUT_DIR/apache2/libapache2-mod-rpaf_${RPAF_VER}_amd64.deb"
dpkg-deb -Zxz --build "$PKG" "$OUT_DEB"
echo "Built $OUT_DEB"
