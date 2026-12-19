# Verification Log (Debian 7 Wheezy `amd64`)

## Active verification work: 2026-12-16

Published verification baseline: `main` `c439c9335a4163851251ddce83f0ddd6908d0639`, Apache `patched-source` `3931d111136a5e976c0d5ed0eeea01f010f99520`, package stamp `20261216.0548`.

- The stage-1 cache key is independent of the per-commit package stamp. Cached chroots contain the base system and static libraries; APR and APR-util are rebuilt with the shared package stamp for every release SHA.
- Wheezy build `49729501834` and Precise build `49729501939` passed. Each checked 92 ELF objects, all four MPM configurations, shared `mod_ssl` over HTTPS/graceful/worker recycling, and HTTP smoke response 200.
- Ordinary sanitizer workflow `49729501797` passed VEX lint, static dependency checks, GCC/Clang ASan+UBSan (including ITK), and Clang TSan for worker/event. The ITK lane used `--itk-same-user`, keeping LeakSanitizer enabled; this run does not claim UID-switch coverage. `deep-checks` was skipped, and Valgrind was not run.
- APT/site publication `49730823244` and GitHub Releases `49730862969` succeeded. Published tags are `wheezy-2.2.22-20-amaxcz.20261216.0548`, `precise-2.2.22-10-amaxcz.20261216.0548`, and `patched-source-2.2.22-amaxcz.20261216.0528`.
- The regular workflow has no external TSan or LSan suppression files. Targeted failure-injection cases listed in the remediation plan remain outside the package smoke-test coverage.

## Previous release candidate: audit remediation 2026-12-15

Apache `patched-source` at that historical verification was `b12081fb7da1acad10724d63b43a07552115041a`.

- **Build workflows:** Wheezy and Precise package builds passed, including package verification, compiler-warning checks, ABI/MMN checks, ELF hardening/static-library checks, all four MPM configuration checks, and HTTP smoke tests.
- **Sanitizers:** the standard sanitizer matrix passed: VEX lint, static dependency checks, GCC and Clang ASan/UBSan, GCC ASan/UBSan on ITK, and Clang TSan on worker and event. The ITK lane used `--itk-same-user` so LeakSanitizer could remain enabled; it does not claim credential-switch coverage.
- **Deep checks:** skipped. The dedicated `-O0`/`-O2` and Valgrind procedure was not run.
- **Publication gate:** publish the APT/site snapshot manually only after Wheezy, Precise, and the standard sanitizer workflow succeed for the same `main` SHA; the release workflow then publishes package and patched-source assets.

The preceding published release and the detailed 2026-12-11 VM notes below are historical evidence. Audit items that still need targeted regression or fault-injection evidence remain tracked in `work/audit-remediation-status-2026-12-15-0648.md` outside the public repository.

## Manual GitHub Actions history cleanup

After all desired build and publication workflows have finished, run `python3 scripts/cleanup_workflow_runs.py` from `public/` to preview cleanup. By default it keeps the newest successful completed run for each workflow, leaves in-progress runs untouched, and retains the newest completed run for any workflow with no successful run. To apply the displayed deletions, rerun with `--apply` and type `DELETE` when prompted. This cleanup is intentionally manual; no workflow or scheduler invokes it.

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
| Static dep tests | `zlib 1.4` `make test` and `OpenSSL 1.1.1zh` (+6 backports) `make test` in Debian 7 VM | PASS |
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
- **`clang-tsan-worker` (`worker` MPM) & `clang-tsan-event` (`event` MPM):** TSan clean under concurrent `ab -n 100 -c 10` HTTPS and 4-thread Digest bursts (the source races are fixed and the workflow runs with `halt_on_error=1` without external TSan suppressions).
- **`o0-valgrind-and-o2` (one-time check):** `-O0 -g` under `valgrind --tool=memcheck --track-origins=yes` and `-O2 -g` passed the full live suite.

## 4. Pending Wheezy VM Test Coverage

- Functional regression tests in the Debian 7 VM for `AddType` / `SetHandler` / `mod_rewrite` (`CVE-2024-38476`, `CVE-2024-38474`, `[UnsafeAllow3F]`, `[UnsafePrefixStat]`).
- Full runtime HTTP serving under `worker`, `event`, and `itk` MPMs in the Debian 7 VM (`worker` and `event` are already verified live in the Ubuntu 26.04 sanitizer suite).

## 5. Manual diagnostic runs on 2026-12-16

These results belong to `main` SHA `13b2846ab17a30ff73b7470be8b1bc9decf51888`; they are not results for later source changes.

- GitHub Actions run `49930358398`: `massif-profile` succeeded. The `fullstack-asan-ubsan`, ordinary `sanitizers`, `deep-checks`, and `heaptrack-profile` jobs were skipped in that run.
- GitHub Actions run `49932375757`: `heaptrack-profile` succeeded. The `fullstack-asan-ubsan`, ordinary `sanitizers`, `deep-checks`, and `massif-profile` jobs were skipped in that run.
- The short push/PR sanitizer workflow succeeded on `d032a136f367b9ba218220ea6cb55870ff0238ca` in run `50002252649`. Wheezy and Precise package workflows succeeded for the same SHA in runs `50002252658` and `50002252653`.

The manual memory-profile results and the later short CI results refer to different source SHAs and different job selections. They do not establish that the current uncommitted audit follow-up has passed compilation or runtime checks.
