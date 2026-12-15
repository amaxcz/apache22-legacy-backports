# Debian 7 Wheezy Build Recipe (`amd64`)

Exact source inputs, static library build flags, packaging changes, and patch series used to reproduce the `apr-util` and `apache2` builds on Debian 7.11 Wheezy (`amd64`).

## Building a Complete Release Package Layer

To rebuild every package for both supported suites with one shared UTC revision, run this from the build VM after syncing `public/` to `/build/repo`:

```bash
BUILD_STAMP="$(date -u +%Y%m%d.%H%M)" /build/repo/scripts/build_release_packages.sh /build/tarballs
```

The script builds the static dependency libraries, APR, APR-util, Apache, and `mod_rpaf` for Wheezy and Precise. Every Debian package produced for a suite receives the same `BUILD_STAMP`; Apache package relationships require an exact matching Apache revision. APR and APR-util keep their package-specific base versions, but receive the same release stamp. The script writes into a new `/build/release-<stamp>/` tree and stops if that output path already exists, so an older package set cannot be mixed into the new layer.

This command intentionally stops after package builds. It does not run runtime checks, sanitizers, CI, or publication. For a single suite, `build_wheezy.sh --stage packages` and `build_precise.sh --stage packages` build the same complete package layer, using the supplied `BUILD_STAMP`.

## 1. Source Inputs

- Debian `apache2`: `apache2_2.2.22-13+deb7u14` (`apache2_2.2.22.orig.tar.gz`, `apache2_2.2.22-13+deb7u14.debian.tar.gz`, `apache2_2.2.22-13+deb7u14.dsc`)
- Debian `apr-util`: `apr-util_1.4.1-3+deb7u1`
- Upstream static dependencies built into `/opt/*-static`:
  - `expat 2.11.0` (+4 CVE PRs + `SYS_getrandom` fallback) -> `/opt/expat-static` (`-std=gnu99 -DXML_DEV_URANDOM`)
  - `pcre 8.45` -> `/opt/pcre-static` (`--disable-jit --disable-stack-for-recursion`)
  - `zlib 1.4` (`-std=gnu99`, `contrib/` excluded) -> `/opt/zlib-static`
  - `openssl 1.1.1zh` (+6 3.5.9/3.5.10 CVE backports) -> `/opt/openssl-static` (`no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp`)

Common compiler flags for all `/opt/*-static` builds:

```text
-O2 -fPIC -fvisibility=hidden -fstack-protector --param=ssp-buffer-size=4 -D_FORTIFY_SOURCE=2
```

## 2. `debian/rules` Diff (`apache2`)

Changes relative to stock `2.2.22-13+deb7u14`:

```diff
--- a/debian/rules
+++ b/debian/rules
@@ -52,8 +52,8 @@
                       --enable-version=static \
                       --with-apr=/usr/bin/apr-1-config \
                       --with-apr-util=/usr/bin/apu-1-config \
-                      --with-pcre=yes \
-                      --enable-pie
+                      --with-pcre=/opt/pcre-static/bin/pcre-config \
+                      --enable-pie --with-z=/opt/zlib-static --with-ssl=/opt/openssl-static
...
-AP2_CFLAGS = -pipe -I/usr/include/xmltok -I/usr/include/openssl -Wall $(shell dpkg-buildflags --get CFLAGS)
-AP2_LDFLAGS = -Wl,--as-needed $(shell dpkg-buildflags --get LDFLAGS)
+AP2_CFLAGS = -pipe -I/usr/include/xmltok -I/opt/openssl-static/include -Wall $(shell dpkg-buildflags --get CFLAGS)
+AP2_LDFLAGS = -Wl,--as-needed -Wl,--exclude-libs,libpcre.a -Wl,--exclude-libs,libz.a -Wl,--exclude-libs,libssl.a -Wl,--exclude-libs,libcrypto.a -Wl,-z,now $(shell dpkg-buildflags --get LDFLAGS)
```

Note: GNU `ld` in Wheezy rejects comma-separated archive lists in `--exclude-libs`, so each static archive is passed via its own `-Wl,--exclude-libs,<lib>` flag.

## 3. Patch Series (`debian/patches/series`)

Appended after Wheezy's last stock patch (`CVE-2019-0217.patch`):

See the [Apache patch series](../patches/apache2/series) for the application order.

All patches are refreshed with zero fuzz (`quilt refresh`) so `dpkg-source -F 0` applies them cleanly.

## 4. Build Command

```bash
cd /root/apache22-work/wheezy/src
debian/rules clean
dpkg-buildpackage -us -uc -b -j4
```

`debian/rules clean` is mandatory after any change in `debian/patches/` because `debian/rules` only copies source files into `debian/build-tree/*` when `build-tree` does not exist.
