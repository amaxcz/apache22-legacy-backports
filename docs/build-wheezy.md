# Debian 7 Wheezy Build Recipe (`amd64`)

Exact source inputs, static library build flags, packaging changes, and patch series used to reproduce the `apr-util` and `apache2` builds on Debian 7.11 Wheezy (`amd64`).

## 1. Source Inputs

- Debian `apache2`: `apache2_2.2.22-13+deb7u14` (`apache2_2.2.22.orig.tar.gz`, `apache2_2.2.22-13+deb7u14.debian.tar.gz`, `apache2_2.2.22-13+deb7u14.dsc`)
- Debian `apr-util`: `apr-util_1.4.1-3+deb7u1`
- Upstream static dependencies built into `/opt/*-static`:
  - `expat 2.11.0` (+4 CVE PRs + `SYS_getrandom` fallback) -> `/opt/expat-static` (`-std=gnu99 -DXML_DEV_URANDOM`)
  - `pcre 8.45` -> `/opt/pcre-static` (`--disable-jit --disable-stack-for-recursion`)
  - `zlib 1.4` (`-std=gnu99`, `contrib/` excluded) -> `/opt/zlib-static`
  - `openssl 1.1.1zh` (+4 3.5.9/3.5.10 CVE backports) -> `/opt/openssl-static` (`no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp`)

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

```text
pcre-8.30-pcre_fullinfo.patch
openssl-1.1.1-support.patch
CVE-2026-33523.patch
CVE-2023-38709_CVE-2024-42516.patch
CVE-2022-22720.patch
CVE-2024-24795.patch
CVE-2024-38476_CVE-2024-39884_CVE-2024-40725.patch
CVE-2025-58098.patch
CVE-2025-65082.patch
CVE-2023-25690.patch
CVE-2024-38474_CVE-2024-38475_CVE-2024-39573.patch
CVE-2021-39275.patch
CVE-2022-28615.patch
CVE-2022-26377.patch
CVE-2022-28614.patch
CVE-2024-43204.patch
CVE-2020-35452.patch
CVE-2025-66200.patch
CVE-2022-31813.patch
CVE-2026-93546.patch
CVE-2026-28780.patch
CVE-2026-34356.patch
CVE-2026-135118.patch
CVE-2026-63292_CVE-2026-109163.patch
CVE-2026-79768.patch
CVE-2026-33006.patch
CVE-2006-20001.patch
CVE-2022-36760.patch
CVE-2020-1934.patch
CVE-2022-37436.patch
CVE-2019-10092.patch
CVE-2024-38477.patch
CVE-2026-48005_CVE-2026-73636_CVE-2026-73637.patch
hardening-audit-fixes.patch
mod_auth_digest-shm-rmm.patch
hardening-audit-fixes-2.patch
hardening-audit-fixes-3.patch
fix-warnings-openssl-1.1.1.patch
fix-warnings-core-and-mpm.patch
fix-warnings-modules.patch
```

All patches are refreshed with zero fuzz (`quilt refresh`) so `dpkg-source -F 0` applies them cleanly.

## 4. Build Command

```bash
cd /root/apache22-work/wheezy/src
debian/rules clean
dpkg-buildpackage -us -uc -b -j4
```

`debian/rules clean` is mandatory after any change in `debian/patches/` because `debian/rules` only copies source files into `debian/build-tree/*` when `build-tree` does not exist.
