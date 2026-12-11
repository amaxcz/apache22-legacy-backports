# apache22-legacy-backports

*We'll build our own httpd. With blackjack and patches.*

[Project website and APT repository](https://apache22-legacy-backports.dont-stop-me-now.com/)

Security backports and statically linked dependency updates for **Apache HTTP Server 2.2.22** on **Debian 7 Wheezy** and **Ubuntu 12.04 Precise (`amd64`)**.

The goal is simple: keep existing `apache2` 2.2 installations running safely without breaking third-party modules or system libraries. Every patch preserves the Apache 2.2 module ABI (`MODULE_MAGIC_NUMBER_MAJOR = 20051115` and unchanged `struct request_rec` layout), while updated `expat`, `pcre`, `zlib`, and `openssl` are compiled statically with hidden symbol visibility directly into the target binaries and modules.

Upstream ASF ended Apache 2.2 support in December 2017 ([ASF 2.2 Vulnerabilities](https://httpd.apache.org/security/vulnerabilities_22.html)), though Debian Wheezy (`2.2.22-13+deb7u14`) carried distribution security fixes through 2019. This repository continues that maintenance line.

## Current Status

- **`apache2` `2.2.22-20+amaxcz.*`** (base `2.2.22-13+deb7u14`) — 14 `.deb` packages built cleanly; zero C compiler warnings across all 4 MPMs (`prefork`, `worker`, `event`, `itk`); Full RELRO + SSP enabled; `mod_auth_digest` SHM/RMM `AuthDigestNcCheck`, `PCRE` ReDoS bounds, `htcacheclean` `-u` privilege drop (`CVE-2026-130902`), and per-request `SSLVerifyDepth` (`CVE-2026-140065`).
- **`apr-util` `1.4.1-3+deb7u1+amaxcz.*`** (base `1.4.1-3+deb7u1`) — built and tested (`make check`); `libexpat1` and `libssl1.0.0` removed from `Depends` (with Expat `2.11.0` + 4 CVE PRs and runtime `SYS_getrandom` → `/dev/urandom` fallback).
- **`libapache2-mod-rpaf` `0.8.4-2+amaxcz.*` (Wheezy) / `0.8.4-1+amaxcz.*` (Precise)** — `gnif/mod_rpaf 0.8.4` built with Full RELRO, backward-compatible `0.6` directive aliases (`RPAFenable`, `RPAFsethostname`, `RPAFproxy_ips`, `RPAFheader`), IPv6/keep-alive/`remote_host` cleanup fixes, thread-safe handling, and `<IfModule rpaf_module>` packaging fix.
- **`libapr1` `1.4.6-3+deb7u2+amaxcz.*` (Wheezy) / `1.4.6-1+amaxcz.*` (Precise)** — rebuilt with Full RELRO + SSP, `CVE-2023-49582` (Unix named SHM `0600` permissions), `CVE-2017-12613` backported to Precise, and `SYS_getrandom` → `/dev/urandom` fallback (`patches/apr/`), preserving `libapr-1.so.0` ABI.
- **`libapache2-mod-php5` `5.4.45-0+deb7u30+amaxcz.20261024.0150`** — verified compatible; loaded into the rebuilt `apache2` and executed PHP test requests without recompiling PHP (PHP 5 packaging lives in a separate repository).
- **Ubuntu 12.04 Precise (`2.2.22-1ubuntu1.15`, `apr-util 1.3.12+dfsg-3`)** — built and verified in the Precise `debootstrap` CI workflow; reuses the unified `patched-source` C tree with Ubuntu-specific `debian/` packaging and branding.
- **APT & VEX Security Portal (`apt_repo.py`, `security.csv`)** — multi-suite APT repository for `wheezy` and `precise` with `Valid-Until` metadata + interactive [Security / CVE Matrix](https://apache22-legacy-backports.dont-stop-me-now.com/security/) ([`security.csv`](https://apache22-legacy-backports.dont-stop-me-now.com/security.csv)) published at [apache22-legacy-backports.dont-stop-me-now.com](https://apache22-legacy-backports.dont-stop-me-now.com/) (`gh-pages`).

## APT Repository, Installation, and Upgrade

APT `0.8`/`0.9` on Debian 7 Wheezy and Ubuntu 12.04 Precise does not support `signed-by=` or modern TLS 1.2+ endpoints out of the box. Download the archive keyring over plain HTTP, verify its pinned SHA-256 checksum, and rely on the RSA-4096 `Release` signature (with `Valid-Until` rollback/freeze protection; if your host has `apt-transport-https` and updated CA roots, you may switch the `deb` URL to `https://`).

- **OpenPGP Fingerprint:** `8DDA A69F DE6C 2B8A 76D1 EEBC 6C97 03C9 87E8 BE47`
- **SHA-256 (`key.gpg`):** `f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02`
- **SHA-256 (`key.asc`):** `d7f3f0da42ddedc9c8b162523a2f893e838877f5a7d138b191c867c39dee47a5`

### Clean Install

<details open>
<summary>Debian 7 Wheezy (<code>wheezy</code>)</summary>

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://apache22-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://apache22-legacy-backports.dont-stop-me-now.com wheezy main" \
  > /etc/apt/sources.list.d/apache22-legacy-backports.list && \
apt-get update && \
apt-get install apache2 libapr1 libaprutil1
# Optional: apt-get install libapache2-mod-rpaf
```

</details>

<details>
<summary>Ubuntu 12.04 Precise (<code>precise</code>)</summary>

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://apache22-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://apache22-legacy-backports.dont-stop-me-now.com precise main" \
  > /etc/apt/sources.list.d/apache22-legacy-backports.list && \
apt-get update && \
apt-get install apache2 libapr1 libaprutil1
# Optional: apt-get install libapache2-mod-rpaf
```

</details>

### Upgrade Existing Installation

Stock `apache2` and `libaprutil1` packages pin exact `= version` dependencies across MPM and helper packages (`apache2-mpm-*`, `apache2.2-common`, `apache2.2-bin`, `libaprutil1-*`), so use `apt-get upgrade` (or list all installed `apache2*` / `libaprutil1*` packages together):

<details open>
<summary>Debian 7 Wheezy (<code>wheezy</code>)</summary>

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://apache22-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://apache22-legacy-backports.dont-stop-me-now.com wheezy main" \
  > /etc/apt/sources.list.d/apache22-legacy-backports.list && \
apt-get update && \
apt-get upgrade
# Or upgrade specific installed packages together (e.g. prefork + apr/apr-util modules):
# apt-get install apache2 apache2-mpm-prefork apache2.2-common apache2.2-bin apache2-utils libapr1 libaprutil1
```

</details>

<details>
<summary>Ubuntu 12.04 Precise (<code>precise</code>)</summary>

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://apache22-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://apache22-legacy-backports.dont-stop-me-now.com precise main" \
  > /etc/apt/sources.list.d/apache22-legacy-backports.list && \
apt-get update && \
apt-get upgrade
# Or upgrade specific installed packages together (e.g. prefork + apr/apr-util modules):
# apt-get install apache2 apache2-mpm-prefork apache2.2-common apache2.2-bin apache2-utils libapr1 libaprutil1
```

</details>

<details>
<summary>Optional: Restrict Repository Scope with APT Pinning</summary>

Package versions in this repository already sort above distro revisions out of the box. However, because `/etc/apt/trusted.gpg.d/` grants repository-wide trust in APT `0.8`/`0.9`, you can optionally add `/etc/apt/preferences.d/apache22-legacy-backports` to accept only Apache 2.2, APR, APR-util, and `mod_rpaf` packages from this origin:

```text
Package: *
Pin: origin "apache22-legacy-backports.dont-stop-me-now.com"
Pin-Priority: 100

Package: apache2 apache2-* apache2.2-* libapr1 libapr1-* libaprutil1 libaprutil1-* libapache2-mod-rpaf
Pin: origin "apache22-legacy-backports.dont-stop-me-now.com"
Pin-Priority: 600
```

</details>

### Verify Your Installation

```bash
apt-cache policy apache2 libaprutil1
apache2 -v
apache2ctl -t
```

### Automatic Updates (`unattended-upgrades`)

To allow `unattended-upgrades` to pull updated packages from this repository, add `/etc/apt/apt.conf.d/55unattended-upgrades-apache22-legacy`:

```text
Unattended-Upgrade::Origins-Pattern {
    "origin=apache22-legacy-backports,archive=wheezy";
    "origin=apache22-legacy-backports,archive=precise";
};
```

## ABI Compatibility (`mod_php5` / `AddType` / `SetHandler`)

- `MODULE_MAGIC_NUMBER_MAJOR` remains `20051115` (`include/ap_mmn.h`).
- `struct request_rec` layout (`include/httpd.h`) is untouched.
- For `CVE-2024-38476` / `CVE-2024-39884` / `CVE-2024-40725`, the trusted `Content-Type` marker is stored in `r->notes` (`AP_REQUEST_TRUSTED_CT_NOTE = "ap_trusted_ct"`) instead of adding a new `bnotes` field to `request_rec`. In `ap_internal_fast_redirect()`, `ap_set_content_type_ex()` runs after `apr_table_overlay()` so stale trust notes from the original request are never inherited.
- Loaded and verified with `libapache2-mod-php5` `5.4.45-0+deb7u30+amaxcz.20261024.0150`.

## Static Dependencies and Hardening

Updating system `libssl1.0.0`, `libpcre3`, `zlib1g`, or `libexpat1` in Debian 7 would break unrelated distribution packages. Instead, all four libraries are built statically under `/opt/*-static` with `-O2 -fPIC -fvisibility=hidden -fstack-protector --param=ssp-buffer-size=4 -D_FORTIFY_SOURCE=2` and linked into the target binaries with per-archive `--exclude-libs` flags and `-Wl,-z,now` (Full RELRO):

| Library | Static Version | Embedded Into | System `Depends` Removed |
|---|---|---|---|
| `expat` | `2.11.0` (+4 CVE PRs, `SYS_getrandom` → `/dev/urandom` fallback) | `libaprutil1` | `libexpat1` |
| `pcre` | `8.45` (`--disable-jit --disable-stack-for-recursion`, ReDoS-bounded) | `apache2` (`mpm-*`) | `libpcre3` |
| `zlib` | `1.4` (`-std=gnu99`, `contrib/` excluded) | `mod_deflate.so` | `zlib1g` |
| `openssl` | `1.1.1zh` (+4 backports, `no-shared no-dso no-dtls no-cms no-sm2 ...`) | `apr_crypto_openssl-1.so` (Wheezy `1.4.1`; `apr_crypto` absent in Precise `1.3.12`), `mod_ssl.so`, `ab` | `libssl1.0.0` |

Note that static linking inside Apache does not alter OS-provided dynamic dependencies:
- **`libphp5.so`**: existing `php5` binaries continue using system `libpcre3`, `libssl1.0.0`, and `zlib1g` (rebuilding PHP 5 lives in a separate repository).
- **`libldap-2.4-2`** (used only if `mod_ldap` / `mod_authnz_ldap` is enabled): links against OS OpenLDAP 2.4 and legacy GnuTLS 2.12 with its inherited CVEs and TLS limitations. Avoid enabling `mod_ldap` / `mod_authnz_ldap` unless required.
- **`libaprutil1-dbd-*`** (such as `sqlite3`, `mysql`, `pgsql`): optional database drivers loaded only when `mod_dbd` / `DBDriver` is explicitly configured; they link against OS database libraries.
- **`libapr1`**: rebuilt in this repository (`1.4.6-3+deb7u2+amaxcz.*` / `1.4.6-1+amaxcz.*`) with `libapr-1.so.0` ABI preserved, Full RELRO + SSP, `CVE-2023-49582`, `CVE-2017-12613` (Precise), and `SYS_getrandom` fallback.
- **Recommended perimeter architecture:** deploy Apache 2.2 on `127.0.0.1` as an isolated legacy backend behind a modern TLS 1.3 perimeter reverse proxy such as [`nginx-legacy-backports`](https://github.com/amaxcz/nginx-legacy-backports) (OpenSSL 3.5). When using `libapache2-mod-rpaf` with `RPAFsethostname On` / `RPAF_SetHTTPS On`, always strip/overwrite client-supplied forwarding headers on the edge proxy:
  ```nginx
  proxy_set_header X-Forwarded-For   $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-Port  $server_port;
  proxy_set_header X-Forwarded-HTTPS "";
  proxy_set_header X-HTTPS           "";
  ```

## Patch Coverage and Documentation

- `patches/apache2/`: **57 patches** in `series` — **41 CVE patch files**, 2 dependency compatibility patches (`pcre-8.30-pcre_fullinfo.patch`, `openssl-1.1.1-support.patch`), `pcre-redos-limits.patch` (`ap_regexec` backtracking/recursion bounds), **10 hardening/SHM patches** (`hardening-audit-fixes.patch` .. `hardening-audit-fixes-9.patch`, `mod_auth_digest-shm-rmm.patch`), `local-version-banner.patch`, and 3 cross-platform compiler warning cleanup patches (`0` C warnings on clean build).
- `patches/apr-util/`: **4 CVE patches** (`CVE-2022-25147`, `CVE-2025-49506`, `CVE-2026-32327`, `CVE-2026-34502`) plus `openssl-1.1.1-support.patch` and `packaging/precise/apr-util-CVE-2017-12618.patch` (Ubuntu Precise `1.3.12+dfsg-3`).
- `patches/expat/` & `patches/openssl/`: **4 Expat PR backports** + `SYS_getrandom` runtime fallback; **4 OpenSSL 3.5.9/3.5.10 backports** (`CVE-2026-35189`, `CVE-2026-54872`, `CVE-2026-75806`, `CVE-2026-107496`) on top of `kzalewski/openssl-1.1.1zh`.
- `patches/mod_rpaf/`: `gnif/mod_rpaf 0.8.4` compatibility aliases (`0.6` directives) and keep-alive/IPv6/`remote_host`/thread-safety hardening.
- [security.csv](security.csv) — machine-readable VEX / CVE status matrix rendered to [/security/](https://apache22-legacy-backports.dont-stop-me-now.com/security/).

Repository branches:
- `main` — patches (`patches/apache2/`, `patches/apr-util/`), Wheezy/Precise packaging diffs (`packaging/`), build scripts (`scripts/`), CI workflows, and documentation
- `patched-source` — unified patched Apache 2.2.22 source tree (`orig.tar.gz` -> Wheezy base -> 57 backport/hardening/warning commits, one commit per patch) for direct static analysis and security auditing
- `upstream-tarballs` — archived original `.tar.gz`/`.dsc` source packages and `SHA256SUMS`

Reference documents:
- [docs/why-legacy-matters.md](docs/why-legacy-matters.md) — background, industrial/legacy use cases, and scope of this maintenance line
- [docs/build-wheezy.md](docs/build-wheezy.md) — source inputs, `/opt/*-static` flags, `debian/rules` diff, and `debian/patches/series` order
- [docs/hardening-and-audit.md](docs/hardening-and-audit.md) — compiler/linker hardening, all 16 code-audit fixes, and `mod_auth_digest` SHM/RMM backport
- [docs/verification.md](docs/verification.md) — package, symbol, RELRO, MPM, `mod_ssl`, and `mod_php5` test results
- [security/cve-matrix.md](security/cve-matrix.md) — audit methodology, upstream references, full CVE matrix, inherited Debian/Ubuntu base status, regression chains, and excluded 2.4-only CVEs
- [CHANGELOG.md](CHANGELOG.md) — build history

---

```http
HTTP/1.1 200 OK
Server: Apatchy/2.2.22 (Shut up, baby, I know it works!)
Connection: keep-alive
```
