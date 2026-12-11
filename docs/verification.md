# Verification Log (Debian 7 Wheezy `amd64`)

Target builds verified:
- `apache2`: `2.2.22-20+amaxcz.20261211.2201` (all 14 `.deb` packages)
- `apr-util`: `1.4.1-3+deb7u1+amaxcz.20261211.0430`

## 1. Version, Dependencies, ABI, and Hardening

| Check | Command / Target | Result |
|---|---|---|
| Package version sort | `dpkg --compare-versions 2.2.22-20+amaxcz.20261211.2201 gt 2.2.22-13+deb7u14` | PASS (sorts newer than `-13+deb7u14` and `-19`) |
| `apache2.2-bin` `Depends` | `dpkg-deb -f apache2.2-bin_*.deb Depends` | PASS: `libapr1`, `libaprutil1`, `libc6`, `libcap2`, `libldap-2.4-2` only; no `libpcre3`, `zlib1g`, `libssl1.0.0`, or `libexpat1` |
| `MODULE_MAGIC_NUMBER_MAJOR` | `include/ap_mmn.h` | PASS: `20051115` |
| Full RELRO (`BIND_NOW`) & ELF hygiene | `run_verify()` loop across all ELF binaries/modules in every `.deb` | PASS: `BIND_NOW` present, non-exec `GNU_STACK`, zero static lib leaks |
| Symbol visibility | `nm -D` on `apache2`, `mod_ssl.so`, `mod_deflate.so` | PASS: `0` exported `pcre_`, `SSL_`/`EVP_`/`CRYPTO_`, or `deflate`/`inflate` symbols |
| Shared library links | `ldd` on `apache2` and `mod_ssl.so` | PASS: no dynamic links to `libssl`, `libcrypto`, `libpcre`, `libz`, or `libexpat` |
| Static dep tests | `zlib 1.4` `make test` and `OpenSSL 1.1.1zh` (+4 backports) `make test` in Debian 7 VM | PASS |
| `htcacheclean` (`CVE-2026-130902`) | `htcacheclean -p /tmp -l 10M` as root in Debian 7 VM | PASS: refused root without `-u` |
| `libapache2-mod-rpaf` (`0.8.4`) | `X-Forwarded-For: 203.0.113.42, 127.0.0.1` against `127.0.0.1` in Debian 7 VM | PASS: `HTTP/1.1 200 OK`, `access.log` recorded `203.0.113.42` |
| Compiler warnings | Clean `dpkg-buildpackage` build log | PASS: `0` C compiler warnings across all 4 MPMs, modules, `ab`, and `suexec` |

## 2. Runtime Checks in Debian 7 VM

- **In-place upgrade:** `dpkg -i` over stock `2.2.22-13+deb7u14` succeeded without dependency conflicts.
- **All 4 MPM binaries (`/usr/lib/apache2/mpm-{prefork,worker,event,itk}/apache2`):** `-V` and `-t -f /etc/apache2/apache2.conf` returned `Syntax OK` on `prefork`, `worker`, `event`, and `itk`.
- **Module loading (`apache2ctl -M`):** verified `ssl_module`, `rewrite_module`, `deflate_module`, `headers_module`, `proxy_module`, `proxy_http_module`, `auth_digest_module`, `vhost_alias_module`, `userdir_module`, `dav_module`, and `dav_fs_module`.
- **Support binaries:** `ab -V`, `htpasswd -h`, `htdigest -h`, `rotatelogs`, `htdbm -h`, `logresolve -h`, `checkgid`, `apache2-suexec -V`, and `apache2-suexec-custom -V` all execute cleanly.
- **HTTP smoke test (`prefork`):** `service apache2 restart` + `curl -sI http://127.0.0.1/` returned `HTTP/1.1 200 OK`.
- **Digest SHM / `AuthDigestNcCheck On` (`prefork`):** verified `Syntax OK`, `curl --digest` `HTTP 200`, and live replay rejection (`200` on first `nc=00000001`, `401` on replay of the same `Authorization` header).
- **Existing `libapache2-mod-php5` (`5.4.45-0+deb7u30+amaxcz.20261024.0150`):** installed alongside rebuilt `apache2`, `apache2ctl -M` showed `php5_module (shared)`, and a PHP test page returned `PHP_OK:5.4.45-0+deb7u30+amaxcz.20261024.0150`.

## 3. Ubuntu 26.04 Compiler, Sanitizer & Valgrind Verification

All 4 sanitizer matrices and the one-time `-O0` Valgrind / `-O2` pass passed against `patched-source` via `.github/workflows/sanitizer-check.yml` and `scripts/test_sanitizers.py` (run `48836444427`):

- **`gcc-asan-ubsan` (`prefork`):** ASan + UBSan + LSan clean across HTTP/HTTPS/AJP/Digest/CGI/SSI/DAV and `SIGTERM` shutdown.
- **`clang-asan-ubsan` (`prefork`):** ASan + UBSan + LSan clean across the full live test suite.
- **`clang-tsan-worker` (`worker` MPM) & `clang-tsan-event` (`event` MPM):** TSan clean under concurrent `ab -n 100 -c 10` HTTPS and 4-thread Digest bursts (see `docs/hardening-and-audit.md` for documented upstream MPM/scoreboard suppressions).
- **`o0-valgrind-and-o2` (one-time check):** `-O0 -g` under `valgrind --tool=memcheck --track-origins=yes` and `-O2 -g` passed the full live suite.

## 4. Pending Wheezy VM Test Coverage

- Functional regression tests in the Debian 7 VM for `AddType` / `SetHandler` / `mod_rewrite` (`CVE-2024-38476`, `CVE-2024-38474`, `[UnsafeAllow3F]`, `[UnsafePrefixStat]`).
- Full runtime HTTP serving under `worker`, `event`, and `itk` MPMs in the Debian 7 VM (`worker` and `event` are already verified live in the Ubuntu 26.04 sanitizer suite).
