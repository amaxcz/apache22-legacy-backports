# apache22-legacy-backports

*We'll build our own httpd. With blackjack and patches.*

[Project website and APT repository](https://apache22-legacy-backports.dont-stop-me-now.com/)

Security backports and statically linked dependency updates for **Apache HTTP Server 2.2.22** on **Debian 7 Wheezy** and **Ubuntu 12.04 Precise (`amd64`)**.

The goal is simple: keep existing `apache2` 2.2 installations running safely without breaking third-party modules or system libraries. Every patch preserves the Apache 2.2 module ABI (`MODULE_MAGIC_NUMBER_MAJOR = 20051115` and unchanged `struct request_rec` layout), while updated `expat`, `pcre`, `zlib`, and `openssl` are compiled statically with hidden symbol visibility directly into the target binaries and modules.

## Current Status

- **`apache2` `2.2.22-20+amaxcz.*`** (base `2.2.22-13+deb7u14`) — 14 `.deb` packages built cleanly; zero C compiler warnings across all 4 MPMs (`prefork`, `worker`, `event`, `itk`); Full RELRO + SSP enabled; `mod_auth_digest` SHM/RMM `AuthDigestNcCheck`, `PCRE` ReDoS bounds, `htcacheclean` `-u` privilege drop (`CVE-2026-130902`), and per-request `SSLVerifyDepth` (`CVE-2026-140065`).
- **`apr-util` `1.4.1-3+deb7u1+amaxcz.*`** (base `1.4.1-3+deb7u1`) — built and tested (`make check`); `libexpat1` and `libssl1.0.0` removed from `Depends` (with Expat `2.11.0` + 4 CVE PRs and runtime `SYS_getrandom` → `/dev/urandom` fallback).
- **`libapache2-mod-rpaf` `0.8.4-2+amaxcz.*` (Wheezy) / `0.8.4-1+amaxcz.*` (Precise)** — `gnif/mod_rpaf 0.8.4` built with Full RELRO, backward-compatible `0.6` directive aliases (`RPAFenable`, `RPAFsethostname`, `RPAFproxy_ips`, `RPAFheader`), IPv6/keep-alive/`remote_host` cleanup fixes, thread-safe handling, and `<IfModule rpaf_module>` packaging fix.
- **`libapr1` `1.4.6-3+deb7u2+amaxcz.*` (Wheezy) / `1.4.6-1+amaxcz.*` (Precise)** — rebuilt with Full RELRO + SSP, `CVE-2023-49582` (Unix named SHM `0600` permissions), `CVE-2017-12613` backported to Precise, and `SYS_getrandom` → `/dev/urandom` fallback; allocator free-list access is serialized across threads, public headers use standard `offsetof`, and APR table flags use defined unsigned shifts (`patches/apr/`), preserving `libapr-1.so.0` ABI. APR-util skips `memcpy` for empty buckets in both supported source versions.
- **`libapache2-mod-php5` `5.4.45-0+deb7u30+amaxcz.20261024.0150`** — verified compatible; loaded into the rebuilt `apache2` and executed PHP test requests without recompiling PHP (PHP 5 packaging lives in a separate repository).
- **Ubuntu 12.04 Precise (`2.2.22-1ubuntu1.15`, `apr-util 1.3.12+dfsg-3`)** — built and verified in the Precise `debootstrap` CI workflow; reuses the unified `patched-source` C tree with Ubuntu-specific `debian/` packaging and branding.
- **APT & VEX Security Portal (`apt_repo.py`, `security.csv`)** — multi-suite APT repository for `wheezy` and `precise` with signed `Valid-Until` metadata refreshed monthly + interactive [Security / CVE Matrix](https://apache22-legacy-backports.dont-stop-me-now.com/security/) ([`security.csv`](https://apache22-legacy-backports.dont-stop-me-now.com/security.csv)) published at [apache22-legacy-backports.dont-stop-me-now.com](https://apache22-legacy-backports.dont-stop-me-now.com/) (`gh-pages`).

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
apt-cache policy apache2 libapr1 libaprutil1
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
| `openssl` | `1.1.1zh` (+6 backports, `no-shared no-dso no-dtls no-cms no-sm2 ...`) | `apr_crypto_openssl-1.so` (Wheezy `1.4.1`; `apr_crypto` absent in Precise `1.3.12`), `mod_ssl.so`, `ab` | `libssl1.0.0` |

The embedded OpenSSL build has both DTLS protocol versions disabled. The 1.1.1zh branch lacks the ECH, AES-SIV, and QUIC implementations referenced in the December VEX entries.

The OpenSSL source archive is pinned and checksummed in `upstream-tarballs`; its base is `kzalewski/openssl-1.1.1zh`, followed by the six fixes listed in `patches/openssl/series`. This describes the source and patch set used for these packages; it does not imply ongoing upstream maintenance of the 1.1.1 branch.

Note that static linking inside Apache does not alter OS-provided dynamic dependencies:
- **`libphp5.so`**: existing `php5` binaries continue using system `libpcre3`, `libssl1.0.0`, and `zlib1g` (rebuilding PHP 5 lives in a separate repository).
- **`libldap-2.4-2`** (used only if `mod_ldap` / `mod_authnz_ldap` is enabled): links against OS OpenLDAP 2.4 and legacy GnuTLS 2.12 with its inherited CVEs and TLS limitations. Avoid enabling `mod_ldap` / `mod_authnz_ldap` unless required.
- **`libaprutil1-dbd-*`** (such as `sqlite3`, `mysql`, `pgsql`): optional database drivers loaded only when `mod_dbd` / `DBDriver` is explicitly configured; they link against OS database libraries.
- **`libapr1`**: rebuilt in this repository (`1.4.6-3+deb7u2+amaxcz.*` / `1.4.6-1+amaxcz.*`) with `libapr-1.so.0` ABI preserved, Full RELRO + SSP, `CVE-2023-49582`, `CVE-2017-12613` (Precise), and `SYS_getrandom` fallback.
- **Forwarded host:** When a trusted proxy selects a different virtual host, mod_rpaf applies that host’s request defaults. Empty forwarded host entries are rejected.
- **Forwarded port:** `RPAF_SetPort` records the trusted forwarded port on the request. Apache’s configured virtual-host listening port remains authoritative for server-wide settings.
- **Recommended perimeter architecture:** deploy Apache 2.2 on `127.0.0.1` as an isolated legacy backend behind a modern TLS 1.3 perimeter reverse proxy such as [`nginx-legacy-backports`](https://github.com/amaxcz/nginx-legacy-backports) (OpenSSL 3.5). When using `libapache2-mod-rpaf` with `RPAFsethostname On` / `RPAF_SetHTTPS On`, always strip/overwrite client-supplied forwarding headers on the edge proxy:
  ```nginx
  proxy_set_header X-Forwarded-For   $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-Port  $server_port;
  proxy_set_header X-Forwarded-Host  $host;
  proxy_set_header X-Host            "";
  proxy_set_header X-Port            "";
  proxy_set_header X-Forwarded-HTTPS "";
  proxy_set_header X-HTTPS           "";
  ```

With `SSLProtocol +TLSv1.3`, client certificates must be requested during the virtual host handshake. Use TLS 1.2 for per-directory client authentication. The `SSLCipherSuite` directive controls TLS 1.2 and earlier. Requests that require client verification may reuse a connection across virtual hosts only when their CA, CRL, verification mode and depth settings match. Select the destination virtual host with SNI when these settings differ.

## Testing and verification

The patched Apache 2.2 source is checked with the complete pinned Apache-Test suite under every compiler and diagnostic profile used by the project. Each profile runs the same suite independently against its own Apache build; the suite is not reduced or replaced between profiles. The project-specific regression tests in `scripts/test_sanitizers.py` also run with each profile.

Sanitizer matrix (7 profiles; the recorded suite has **6,871 Apache-Test checks** per profile):

- GCC ASan/UBSan with LeakSanitizer, using `prefork`;
- GCC ASan/UBSan with LeakSanitizer, using `itk`;
- Clang ASan/UBSan with LeakSanitizer, using `prefork`;
- Clang ASan/UBSan with LeakSanitizer, using `worker`;
- Clang ASan/UBSan with LeakSanitizer, using `event`;
- Clang TSan, using `worker`;
- Clang TSan, using `event`.

In the ITK profile, LeakSanitizer is disabled for the focused process-identity integration checks because the MPM changes the server UID. LeakSanitizer remains enabled for that profile's Apache-Test run, which runs the harness as `www-data`.

Additional diagnostic and profiling builds (each running the same complete Apache-Test suite):

- GCC ASan/UBSan at `-O0` and `-O2`, using `prefork`;
- GCC Valgrind Memcheck at `-O0`, using `prefork`;
- Valgrind Massif and Heaptrack memory profiling, each using `prefork`;
- full-stack Clang ASan/UBSan with LeakSanitizer and use-after-scope checks, instrumenting Apache, APR with pool debugging, APR-util, Expat, PCRE, zlib, and OpenSSL, using `prefork`;
- full-stack Clang MSan (MemorySanitizer with origin tracking and OpenSSL `no-asm`), opt-in via workflow input, using `prefork`;
- report-only static analysis (`gcc -fanalyzer` and Clang `scan-build`) on the Apache build, retaining the raw logs and HTML reports as workflow artifacts.

Running modern GCC/Clang static analyzers and sanitizers on Ubuntu 26.04 is a deliberate safeguard for the legacy production builds: Debian Wheezy (GCC 4.7) and Ubuntu Precise (GCC 4.6) do not detect or warn on many uninitialized reads, missing error checks, or subtle undefined-behavior paths. Finding and fixing those issues with newer compilers makes the code compiled by the older production toolchains substantially safer and more predictable.

The Wheezy and Precise workflows also test the actual production packages. After installing each package set in its target chroot, the workflow runs the same complete pinned Apache-Test suite against that installed prefork binary, with the target distribution's Perl and test modules and without sanitizer instrumentation. Separate package checks cover ABI, ELF, all-MPM configuration, live HTTP, shared-`mod_ssl` TLS, graceful restart, worker recycling, and effective UID/GID for both `AssignUserID nobody:nogroup` and `AssignUserID www-data:www-data` under packaged ITK. Each package suite has its own retained log artifact.

See the [sanitizer workflow](.github/workflows/sanitizer-check.yml) and [Apache-Test harness notes](docs/apache-test-harness.md).

## Patch Coverage and Documentation

- `patches/apache2/` contains **250 patches** in [series](patches/apache2/series). CVE backports are listed in [security.csv](security.csv). General hardening is organized by subsystem. Follow-up fixes cover malformed SHMCB indexes, bounded RewriteMap program I/O and expression scans, imagemap coordinate parsing, external filter stage validation, high-rate request timeout arithmetic, bounded SSI subrequests, checked forensic record sizing, correct `htpasswd` MD5 status handling, serialized worker process-generation initialization before fork, bounded SSL DBM cache pools, checked AJP response strings, checked rewrite expansion failures, session-cache pool lifetimes, child-process cleanup, signal-safe MPM shutdown across graceful reconfiguration, bounded cache maintenance, validated support tools, strict listener and deflate numeric parsing, checked rare startup and cleanup paths, header-filter error propagation, strict integer parsing for cache, proxy, DAV, ident, DBD, expires, rewrite, and metadata settings, an empty-URI guard in `mod_cern_meta`, audited `ab`, `htdbm`, `rotatelogs`, and `suexec` fixes, final cache, FTP, SSL error-path, prefork signal cleanup, mod_ssl DSO cleanup lifetime with ASN.1 cache storage owned by the process pool, source audit fixes for parser bounds, proxy streams, cache synchronization, LDAP values, DAV and SSI subrequest pool lifetimes, SSL credentials, MPM shutdown, support tools, and sanitizer-detected callback and worker-thread races, ApacheBench TLS retry cleanup after stale poll events, thread-safe local-time formatting for status timestamps, and the 2026-12-18 follow-up fixes for proxy cookie attributes, LDAP/cache state, DAV cleanup, request lifetimes, filters, TLS, support tools, and APR-tracked CGI subprocess cleanup during graceful restarts. The 2026-12-19 audit fixes address per-request authentication state, cache error propagation, DAV lock-record handling, deflate brigade ownership and flush state, SSI numeric entity bounds, AJP response ordering, balancer busy accounting, FTP header lifetime, SHMCB generation cleanup, SSL certificate reload iteration, event MPM teardown, request-path capacity checks, and ApacheBench TLS polling. The 2026-12-20 follow-up fixes proxy response framing errors, incomplete memory-cache entries, bounded AJP request bodies, split gzip input, LDAP compare keys, DBD credential lifetime, stale ApacheBench poll events, LDAP ABI compatibility, bounded FTP path scanning, cache geometry validation, and error handling for proxy and gzip streams. The 2026-12-20 audit patch also closes confirmed disk-cache publication, LDAP status snapshot, type-map parsing, AJP body replay, TLS shutdown, authn alias, RewriteMap, filter-progress, event-MPM cleanup, DAV, balancer route, SSL ownership, and echo brigade lifetime defects. The 2026-12-21 audit patch preserves filter errors through proxy, CGI, DAV, and XML input paths; fixes filter-chain inheritance, header-edit error responses, external-filter error buckets, blocking gzip flushes, FTP root paths, inherited `ExpiresByType` wildcards, RewriteMap line handling, LDAP cache output, and `htpasswd` option parsing. The 2026-12-21 follow-up preserves FTP listing filename state and clears closed disk-cache handles. The 2026-12-22 audit follow-up adds guards and cleanup for auth/LDAP failures, cache and DAV state, filters, HTTP/CGI handling, proxy responses, SSL callbacks and session caches, worker pools, scoreboard sizing, support utilities, stale-cache lock ownership, request-pool failures, DAV lock-discovery serialization, non-sticky balancer accounting, and `htpasswd` temporary-file cleanup; tracked `.orig` backups were removed from the `patched-source` snapshot.
- Apache configuration hardening includes bounded numeric `IfVersion` comparisons and explicit reporting of version regex errors. Proxy sections require a nonempty pattern after normalization. Prefork and TLS configuration numbers are checked before narrowing, and method masks keep their existing storage layout.
- HTTP request-line and header parsing checks remaining capacity before adding bucket lengths and avoids overflow during buffer growth; byte-range lengths and decimal syntax are validated before use.
- DAV state and property records are length-checked before use; file updates use exclusive temporary files and preserve the prior file on failure. `htpasswd` replaces files atomically, and `logresolve` bounds its DNS cache.
- `patches/apr-util/`: **4 CVE patches** (`CVE-2022-25147`, `CVE-2025-49506`, `CVE-2026-32327`, `CVE-2026-34502`) plus `openssl-1.1.1-support.patch` (Wheezy OpenSSL driver compatibility and cipher context cleanup) and `brigade-flatten-zero-length.patch` (safe empty buckets) and `packaging/precise/apr-util-CVE-2017-12618.patch` (Ubuntu Precise `1.3.12+dfsg-3`).
- The Apache audit hardening covers regex error handling and fail-closed ProxyPassMatch evaluation, Digest replay tracking, DBM/SHMCB TLS session caches, Worker/Event queue ownership, scoreboard bounds, checked core numeric parsing, listener cleanup, async-signal-safe fatal handling, LDAP cache allocation cleanup and credential handling, and the bundled administration tools.
- ApacheBench rejects invalid/non-regular POST input, closes file handles and buffers on error, and safely accepts empty files.
- Disk-cache metadata uses full writes, atomic replacement of complete header files, checked metadata rewinds, and failed temporary-file cleanup; body-size accounting checks bounds before addition and reports publication errors.
- `patches/expat/` & `patches/openssl/`: **4 Expat PR backports** + `SYS_getrandom` runtime fallback; **6 OpenSSL backports** (`CVE-2026-35189`, `CVE-2026-54872`, `CVE-2026-75806`, `CVE-2026-107496`, `CVE-2026-107493`, `CVE-2026-121482`) on top of `kzalewski/openssl-1.1.1zh`.
- `patches/mod_rpaf/`: `gnif/mod_rpaf 0.8.4` compatibility aliases (`0.6` directives) and keep-alive/IPv6/`remote_host`/thread-safety hardening.
- [security.csv](security.csv) — machine-readable VEX / CVE status matrix rendered to [/security/](https://apache22-legacy-backports.dont-stop-me-now.com/security/).

Repository branches:
- `main` — patches (`patches/apache2/`, `patches/apr-util/`), Wheezy/Precise packaging diffs (`packaging/`), build scripts (`scripts/`), CI workflows, and documentation
- `patched-source` — unified patched Apache 2.2.22 source tree (`orig.tar.gz` -> Wheezy base -> the patch series) for direct static analysis and security auditing
- `upstream-tarballs` — archived original `.tar.gz`/`.dsc` source packages and `SHA256SUMS`

GitHub Releases also publishes `apache2-2.2.22-patched-source.tar.gz` and `SHA256SUMS` under a `patched-source-2.2.22-amaxcz.*` tag pointing to the archived source commit.

Reference documents:
- [docs/why-legacy-matters.md](docs/why-legacy-matters.md) — background, industrial/legacy use cases, and scope of this maintenance line
- [docs/build-wheezy.md](docs/build-wheezy.md) — source inputs, `/opt/*-static` flags, `debian/rules` diff, and `debian/patches/series` order
- [docs/hardening-and-audit.md](docs/hardening-and-audit.md) — compiler/linker hardening, source-audit fixes, and the `mod_auth_digest` SHM/RMM backport
- [docs/apache-test-harness.md](docs/apache-test-harness.md) — pinned Apache-Test revision, expected skips, local result, and required execution in sanitizer and profiling jobs
- [docs/verification.md](docs/verification.md) — package, symbol, RELRO, MPM, `mod_ssl`, and `mod_php5` test results
- [security/cve-matrix.md](security/cve-matrix.md) — audit methodology, upstream references, full CVE matrix, inherited Debian/Ubuntu base status, regression chains, and excluded 2.4-only CVEs
- [CHANGELOG.md](CHANGELOG.md) — build history

---

```http
HTTP/1.1 200 OK
Server: Apatchy/2.2.22 (Shut up, baby, I know it works!)
Connection: keep-alive
```
