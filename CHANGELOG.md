# Changelog

## 2026-12-12 (Pass 8 / Pass 9) — Cross-VHost mTLS, `mod_substitute`, `mod_dav_lock`, `mod_rpaf` & Precise `apr-util`

- **`apache2` (`2.2.22`):**
  - `CVE-2026-29169.patch`: fixed `mod_dav_lock` indirect-lock NULL pointer dereference in `dav_generic_refresh_locks()` (`dp_scan` vs `dp`, backport of upstream `r1933354`).
  - `CVE-2026-59797.patch`: disallowed `file()` expression function inside `.htaccess` `SSLRequire` context in `mod_ssl` (`ssl_expr_has_file_func()`).
  - `hardening-audit-fixes-9.patch`:
    - `mod_ssl` (`ssl_engine_kernel.c`): enforced per-vhost CA mismatch checks on fresh non-resumed keep-alive connections without `renegotiate` (`H-01`).
    - `mod_substitute.c`: cleaned `ctx->linebb`/`ctx->pattbb`/`ctx->passbb` and reset `ctx->line_len` on all error paths before `apr_pool_clear(ctx->tpool)`, enforced `AP_SUBST_MAX_LINE_LEN` on single-bucket lines and quick/non-flatten paths, and tracked `s1_len` in `SEDSCAT` (`H-03`).
    - `mod_authnz_ldap.c`, `mod_proxy_balancer.c`, `mod_proxy_connect.c`, `mod_autoindex.c`, `htcacheclean.c`, `rotatelogs.c`, `event.c`/`worker.c`: removed dead `sent_user == NULL` check, failed closed on `PROXY_THREAD_LOCK`, marked partially-sent CONNECT responses `aborted`/`AP_CONN_CLOSE`, replaced `atoi()` with `apr_strtoi64()`, checked `max <= 0` in `htcacheclean`, checked `apr_time_exp_gmt()`/`apr_snprintf()` in `rotatelogs`, and switched `dying`/`workers_may_exit`/`listener_may_exit` to `apr_atomic_cas32`/`xchg32`.
- **`libapache2-mod-rpaf` (`0.8.4`):**
  - Fixed subrequest early-return, re-evaluated `cfg->enable` after `ap_update_vhost_from_headers()`, and prevented `X-Forwarded-Proto: http` from falling through to `X-Forwarded-HTTPS`/`X-HTTPS` (`H-04`).
- **`apr` / `apr-util`:**
  - `patches/apr/sys-getrandom-fallback.patch`: used `GRND_NONBLOCK` (`0x0001`), reset `errno = 0`, and fell back to `DEV_RANDOM` on `ENOSYS`/`EPERM`/`EACCES`/`EAGAIN`.
  - `patches/apr-util/CVE-2026-34502.patch`: cleaned `conn->tb` on error in `get_server_line()`, added `errno`/`INT64_MAX/APR_USEC_PER_SEC` check in `stat_read_time()`, and replaced `apr_atoi64()` with `strtoull()` in `stat_read_uint64()`.
  - `patches/apr-util/CVE-2025-49506.patch` & `packaging/precise/apr-util-CVE-2025-49506.patch`: zero-initialized `sample` and added `__GNUC__` `always_inline` branch.
  - `packaging/precise/apr-CVE-2017-12613.patch`: removed invalid `return APR_EBADDATE;` in `void SystemTimeToAprExpTime()`.
  - `packaging/precise/apr-util-CVE-2017-12618.patch` & `scripts/build_precise.sh`: backported `CVE-2017-12618` to Ubuntu Precise `apr-util 1.3.12+dfsg-3`.
- **VEX, Docs & Tests:**
  - Updated `security.csv` (`CVE-2026-28780` High, added `CVE-2017-12618`, `CVE-2026-29169`, `CVE-2026-59797`, `CVE-2026-34032`, `CVE-2026-33857`, `CVE-2026-34059`), `README.md`, and `scripts/test_sanitizers.py` (cross-vhost mTLS and repeated `mod_substitute` `APR_ENOSPC` tests).

## 2026-12-12 (Pass 7 — Part 2) — `libapr1` (`1.4.6`) Hardening & CVE Backports

- **`libapr1` (`1.4.6-3+deb7u2+amaxcz.*` Wheezy / `1.4.6-1+amaxcz.*` Precise):**
  - Rebuilt `apr 1.4.6` with `libapr-1.so.0` ABI preserved, Full RELRO (`-Wl,-z,now`), SSP (`--param=ssp-buffer-size=4`), and `_FORTIFY_SOURCE=2`.
  - Backported `CVE-2023-49582` (`patches/apr/CVE-2023-49582.patch` — `0600` permissions on Unix named shared memory segments in `shmem/unix/shm.c`).
  - Backported `CVE-2017-12613` (`packaging/precise/apr-CVE-2017-12613.patch`) to Ubuntu Precise `1.4.6-1` (already present in Wheezy `1.4.6-3+deb7u2`).
  - Added `patches/apr/sys-getrandom-fallback.patch` (`SYS_getrandom` `318`/`355` with `ENOSYS` fallback to `/dev/urandom` in `misc/unix/rand.c`).
  - Added `apr` CVEs (`CVE-2023-49582`, `CVE-2017-12613`, `CVE-2022-24963`, `CVE-2022-28331`) to `security.csv` and `scripts/lint_vex.py`.

## 2026-12-12 (Pass 7) — Proxy/Framing/TLS/CLI Hardening, VEX Sync & Supply Chain

- **`apache2` (`2.2.22`):**
  - Added `hardening-audit-fixes-5/6/7/8.patch` plus 5 additional CVE backports (`CVE-2026-56153`, `CVE-2026-56154`, `CVE-2026-42356`, `CVE-2026-42528`, `CVE-2026-121991`):
    - `mod_proxy_scgi.c`: fixed signedness OOB read (`long readlen` instead of `apr_size_t` with `ap_get_client_block()` `-1`).
    - `server/protocol.c` & `mod_proxy_ajp.c`: moved strict `HTTP/1.0 Transfer-Encoding`, non-`chunked` `TE`, and `Content-Length` syntax/duplicate validation into `ap_read_request()` and pre-header `mod_proxy_ajp`.
    - `mod_proxy_connect.c`: fixed `POLLHUP`/`POLLERR` busy-loop (`rv = APR_EOF`), replaced `-1` infinite poll timeout with configured timeout, moved `AllowCONNECT` check before DNS lookup, and checked `apr_snprintf`/`apr_socket_send` errors.
    - `mod_substitute.c`: checked `apr_brigade_pflatten`/`apr_bucket_read`/`do_pattmatch` return values and added 1 MiB line/expansion limits.
    - `mod_ssl`: excluded `TLSv1.3` from default `SSL_PROTOCOL_ALL` (opt-in `+TLSv1.3` while keeping per-directory `SSLVerifyClient` compatible), added `SSL_CTX_new()` `NULL` check, restored OpenSSL 1.1.0+ native auto-ECDH, and cleaned up nested `#if` blocks.
    - `mod_disk_cache.c` & `mod_proxy_balancer.c`: checked `apr_file_read_full`/`apr_file_close`; synchronized SHM worker updates with `PROXY_THREAD_LOCK`, `apr_cpystrn`, and `apr_strtoi64`.
    - `support/htpasswd.c`, `htdbm.c`, `ab.c`, `suexec.c`: fixed `mkrecord` off-by-one, removed `rand()` fallback in `ALG_CRYPT`/`htdbm`, added `secure_zero`, fixed `ab -f TLS1*` version pinning, and replaced `atoi` with `strtoul` in `suexec`.
- **`libapache2-mod-rpaf` (`0.8.4-2+amaxcz.*` Wheezy / `0.8.4-1+amaxcz.*` Precise):**
  - Saved/reset/restored `c->remote_host` and `c->double_reverse` across keep-alive requests (`MED-5`).
- **`apr-util` (`CVE-2026-34502.patch`):**
  - Replaced `atoi()` in `stat_read_uint32` / `stat_read_time` with range-checked `apr_strtoi64()`.
- **Verification, VEX & APT Supply Chain (`build_wheezy.sh`, `build_precise.sh`, `apt_repo.py`, `scripts/lint_vex.py`):**
  - Expanded `run_verify()` to check `BIND_NOW`, non-exec `GNU_STACK`, `ldd`, and `nm -D` (`XML_*` included) across all `.deb` ELF binaries; added `SHA256SUMS` checks to every build stage and `build_mod_rpaf.sh`; fixed `htcacheclean` `-u` option parsing; replaced `root <root@localhost>` in `debian/changelog`.
  - Fixed `CVE-2026-33006` and `CVE-2024-43204` descriptions in `security.csv`, added `scripts/lint_vex.py`, added `Valid-Until` (90 days) to APT `Release` files, and documented `/etc/apt/preferences.d/` pinning and OS dynamic dependencies (`libldap-2.4-2`, `libapr1`).

## 2026-12-12 — Static Dependency Refresh, Blind-Spot Hardening & `libapache2-mod-rpaf`

- **Static dependencies (`/opt/*-static`):**
  - `zlib 1.3.2` -> `zlib 1.4` (`-std=gnu99`, `contrib/` excluded; closes `CVE-2026-85091`, `THM-ZLIB-001`, `TOB-ZLIB-*`, scanner hygiene for `CVE-2026-4738`).
  - `expat 2.11.0`: added 4 upstream post-release PRs (`patches/expat/`: `CVE-2026-141595`, `CVE-2026-137992`, `CVE-2026-139881`, `CVE-2026-141596`) plus `05-sys-getrandom-fallback.patch` (`SYS_getrandom` `318`/`355` fallback so Expat uses `getrandom(GRND_NONBLOCK)` on backported `3.17+`/`5.15`/`6.8`/`7.0` kernels and gracefully falls back to `/dev/urandom` on `ENOSYS` on `3.2` kernels).
  - `openssl 1.1.1w` -> `kzalewski/openssl-1.1.1zh` configured with `no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp`, plus 4 manual backports from OpenSSL `3.5.9`/`3.5.10` (`patches/openssl/`: `CVE-2026-35189`, `CVE-2026-54872`, `CVE-2026-75806`, `CVE-2026-107496`); `make test` passed in Debian 7 VM.
- **`apache2` (`2.2.22`):**
  - `pcre-redos-limits.patch`: bounded `pcre_exec()` in `server/util_pcre.c` (`ap_regexec()`) with stack-local `pcre_extra` (`match_limit = 250000`, `match_limit_recursion = 10000`) without altering `struct ap_regex_t` ABI.
  - `CVE-2026-130902.patch`: backported `htcacheclean -u <user>` and root refusal from Apache `2.4.72` (commit `5e6376343c` / PR `#1191`), and updated `/etc/init.d/apache2` `start_htcacheclean` to pass `-u"${HTCACHECLEAN_USER:-www-data}"`.
  - `CVE-2026-140065.patch`: backported per-directory `SSLVerifyDepth` enforcement on every request in `mod_ssl` (`ssl_hook_Access()`).
  - Verified `mpm-itk` in Wheezy/Precise already carries `2.2.17-01` (`CVE-2011-1176` fixed, `setgid`/`initgroups`/`setuid` return checks).
- **`libapache2-mod-rpaf` (`0.8.4-1+amaxcz.*`):**
  - Integrated `gnif/mod_rpaf 0.8.4` (`scripts/build_mod_rpaf.sh`, `patches/mod_rpaf/01-compat-0.6-and-hardening.patch`) with `0.6` directive aliases (`RPAFenable`, `RPAFsethostname`, `RPAFproxy_ips`, `RPAFheader`), `r->headers_in` `apr_pstrdup` fix, keep-alive `rpaf_https` / IPv6 `apr_sockaddr_t` cleanup fixes, thread-safe `worker`/`event` MPM handling, Full RELRO, and `<IfModule rpaf_module>` in `rpaf.conf`.
- **Security / VEX Portal (`security.csv`, `apt_repo.py`):**
  - Added machine-readable `security.csv` and interactive `/security/` portal rendered alongside the multi-suite APT repository.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.2201`

- `apache2` (`2.2.22-20+amaxcz.20261211.2201`):
  - Added `hardening-audit-fixes-4.patch` addressing third-pass adversarial source audit findings:
    - `modules/proxy/ajp_header.c` (`ajp_parse_data`): guarded `msg->len < 8` before subtracting header overhead to prevent unsigned 16-bit underflow and up to 64 KiB heap OOB read.
    - `modules/proxy/ajp_msg.c` (`ajp_msg_peek_uint16`, `ajp_msg_peek_uint8`): fixed off-by-one bounds checks against `msg->len`.
    - `modules/generators/mod_autoindex.c`: rejected `NameWidth < 5` and `DescriptionWidth < 12` (including `0` / non-numeric values) to prevent negative-length `memcpy()` in `output_directories()`.
    - `modules/generators/mod_cgid.c` (`cgid_server`): checked `unixd_setup_child()` return value and aborted if privilege drop fails.
    - `modules/proxy/mod_proxy_ftp.c`: guarded `strcat(ctx->buffer, "\n")` against 1-byte overflow past `ctx->buffer` when long listing lines lack CR/LF.
    - `modules/filters/mod_deflate.c`, `modules/proxy/mod_proxy_http.c`, `server/core_filters.c`: checked `apr_bucket_read()` return status before passing `data`/`len` to zlib/files/brigades, and registered `deflate_ctx_cleanup()` in `deflate_in_filter`.
    - `modules/ssl/ssl_engine_kernel.c` (`renegotiate_quick`): freed `cert` / owned `cert_stack` on all return paths and checked `X509_STORE_CTX_new()` for `NULL`.
    - `modules/ssl/ssl_engine_pphrase.c`: replaced `memset()` before return with `OPENSSL_cleanse()`.
    - `support/ab.c`: replaced unbounded `strcpy()` of CLI `-T` / `-X` arguments with `apr_cpystrn()`.
    - `modules/proxy/mod_proxy_balancer.c`: switched `balancer_nonce` comparison to constant-time.
    - `modules/dav/fs/dbm.c` (`dav_build_key`): widened `nsbuf` to 32 bytes and switched `sprintf()` to `apr_snprintf()`.
  - Rebuilt in Debian 7 VM with `0` C warnings, ABI `20051115`, Full RELRO, and `HTTP 200 OK` on `prefork`.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.1755`

- `apache2` (`2.2.22-20+amaxcz.20261211.1755`):
  - Added `hardening-audit-fixes-3.patch` addressing Ubuntu 26.04 TSan and modern GCC/Clang findings:
    - `modules/metadata/mod_unique_id.c`: replaced non-atomic `cur_unique_id.counter` read-modify-write in `gen_unique_id()` with `apr_atomic_inc32(&unique_id_counter)` (fixed live TSan data race under `worker` MPM).
    - `server/util_pcre.c`: removed `((ap_regex_t *)preg)->re_erroffset = (apr_size_t)(-1)` mutation in `ap_regexec()` on shared compiled regexes (fixed live TSan data race under `worker` MPM).
    - `modules/ssl/ssl_engine_config.c`: replaced `atoi()` + `< 0` on unsigned `apr_size_t` in `ssl_cmd_SSLRenegBufferSize()` with strict `apr_strtoi64()` bounds validation.
    - `include/http_core.h`, `server/core.c`: changed `content_md5 : 2` bitfield from `signed` to `unsigned` (preventing `2` from truncating to `-2`) and clarified `strcmp(cmd->path, "/") != 0`.
    - `modules/generators/mod_status.c`: fixed `proc_tcs = proc_tcs;` self-assignment typo to `proc_tcs = tmp_tcs;`.
    - `modules/metadata/mod_headers.c`: replaced `tag->arg = '\0';` with `NULL`.
    - `modules/cache/cache_util.c`: sized `enc_table[65]` so the NUL terminator is not truncated.
    - `modules/cache/mod_mem_cache.c`: protected `obj->complete = 1;` writes in `store_body()` with `sconf->lock` to match `open_entity()` (fixed live TSan data race under `event` MPM).
  - Verified `0` C compiler warnings, ABI `20051115`, Full RELRO, and HTTP 200 on `prefork` in Debian 7 VM, plus green Ubuntu 26.04 GCC/Clang ASan+UBSan+LSan, Clang TSan (`worker`/`event`), `-O0` Valgrind memcheck, and `-O2` checks (`scripts/test_sanitizers.py`).

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.1715`

- `apache2` (`2.2.22-20+amaxcz.20261211.1715`):
  - Added `hardening-audit-fixes-2.patch` addressing verified findings from the second full-source audit:
    - AJP (`ajp_msg.c`, `ajp_header.c`): strict `msg->len` / NUL-terminator bounds in `ajp_msg_get_*` and return `rc` instead of `NULL` `r->headers_out` in `ajp_unmarshal_response()`.
    - Proxy (`proxy_util.c`, `mod_proxy_ftp.c`): `%00` truncation / slice-bounds / `(unsigned char)` fixes in `ap_proxy_canonenc()`, per-request `r->pool` `forward_info` with scrubbed `proxy_auth` in `ap_proxy_determine_connection()`, and `n > 0` underflow guard in `proxy_send_dir_filter()`.
    - SSL/TLS (`ssl_expr_scan.l/.c`, `ssl_util_ssl.c`, `ssl_engine_io.c`, `ssl_engine_rand.c`, `ssl_engine_init.c`): `caStr` bounds check in `yylex()`, embedded `\0` rejection in `SSL_X509_getCN()`, `X509_check_host()` SAN/wildcard support for `SSLProxyCheckPeerCN`, `readbytes < 0` + 64-bit comparison in `ssl_io_filter_input()`, `RAND_poll()` replacing uninitialized `stackdata`, and `ssl_log_ssl_error()` replacing `ERR_print_errors_fp(stderr)`.
    - Auth/LDAP (`mod_authnz_ldap.c`, `util_ldap.c`, `mod_authn_file.c`, `mod_auth_digest.c`): `reqs_arr` `NULL` check, blank `r->user` / `sent_user` guards, `sec->groupattr` lock scope, `volatile` password/line scrubbing, `opaque_lock` around `*otn_counter`, `digest_consttime_equals` before `nonce_time` decode, and strict `*endptr == '\0'` on `nc`.
    - Core/Filters/Cache/Support (`mod_substitute.c`, `cache_cache.c`, `server/util.c`, `http_filters.c`, `unixd.c`, `mod_cern_meta.c`, `util_script.c`, `util_pcre.c`, `mod_dumpio.c`, `mod_usertrack.c`, `htpasswd.c`): zero-length regex loop + `ap_pregsub` `NULL` guards, empty-cache eviction `NULL` guard, exact `ap_find_token()` length match, strict `TE` + `apr_isdigit(*lenp)` `CL` validation, `apr_strtoi64` UID parsing, `len > 0` trailing-space trimming, `ap_regexec` `INT_MAX` bounds, `mod_dumpio` `malloc` `NULL` + `ap_escape_logitem()`, and `apr_generate_random_bytes()` in `htpasswd`/`mod_usertrack`.
  - Verified `0` C compiler warnings, ABI `20051115`, Full RELRO, symbol isolation, and HTTP 200 on `prefork` in Debian 7 VM.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.1545`

- `apache2` (`2.2.22-20+amaxcz.20261211.1545`):
  - Added `mod_auth_digest-shm-rmm.patch` enabling shared-memory client/nonce-count tracking in `modules/aaa/mod_auth_digest.c`:
    - Removed `#undef APR_HAS_SHARED_MEMORY` / `#define APR_HAS_SHARED_MEMORY 0` and wired `apr_rmm_init()`, `apr_rmm_destroy()`, `apr_rmm_addr_get()`, and `apr_rmm_offset_get()` for `client_list`, `opaque_cntr`, `otn_counter`, `add_client()`, and `gc()`.
    - Replaced `tmpnam()` with anonymous `apr_shm_create(..., NULL, ctx)` and `apr_global_mutex_create(..., NULL, APR_LOCK_DEFAULT, ctx)` + `unixd_set_global_mutex_perms()`.
  - Verified `0` C compiler warnings and live `AuthType Digest` + `AuthDigestNcCheck On` replay protection (`200` on first `nc=00000001`, `401` on replay) in Debian 7 VM.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.1530`

- `apache2` (`2.2.22-20+amaxcz.20261211.1530`):
  - Extended `hardening-audit-fixes.patch` with 6 additional fixes from external security audit verification:
    - `modules/cache/mod_mem_cache.c`: added `APR_SIZE_MAX / 1024` overflow check in `set_max_cache_size()` and `val == 0 || val > INT_MAX` bounds check in `set_max_object_count()`.
    - `modules/cache/cache_cache.c` (`cache_init`): added `NULL` checks for `malloc(sizeof(cache_cache_t))`, `cache_hash_make()`, and `cache_pq_init()` with proper cleanup on failure.
    - `modules/proxy/mod_proxy_balancer.c`: replaced raw `isspace()` with `apr_isspace()` on `char` values in `set_balancer_param()`.
    - `modules/proxy/mod_proxy.c`: replaced unchecked `strtol(str, NULL, 10)` in `set_proxy_timeout()` with strict `errno`/`end`/OWS/non-negative validation.
    - `modules/aaa/mod_auth_basic.c`: added `auth_basic_secure_bzero()` (`volatile unsigned char *`) to scrub the decoded Basic password from `r->pool` immediately after `check_password()`.
    - `modules/ssl/ssl_util.c` (`ssl_asn1_table_set`, `ssl_asn1_table_unset`): added `length <= 0` and `malloc()` `NULL` checks, and `OPENSSL_cleanse()` before `free(asn1->cpData)`.
  - Verified `0` C compiler warnings, ABI/Full RELRO/symbol isolation, `prefork`/`itk` `-t`, `worker`/`event` `-V`, and HTTP 200 on `prefork` in Debian 7 VM.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.1518`

- `apache2` (`2.2.22-20+amaxcz.20261211.1518`):
  - Added `hardening-audit-fixes.patch` addressing 10 code-audit findings:
    - `modules/ssl/ssl_engine_kernel.c` (`ssl_callback_SSLVerify_CRL`): fixed `X509_OBJECT` leak when `!mctx->crl`, double-free/UAF on second CRL lookup, leak on missing issuer CRL, unchecked `X509_OBJECT_new()`/`BIO_new()` `NULL` returns, and negative `BIO_read()` index before `buff[n] = '\0'`.
    - `modules/ssl/ssl_engine_io.c`: moved `init_bio_methods()` from lazy connection-time init to single-threaded `ssl_io_filter_register()` (eliminates thread race in `worker`/`event`).
    - `modules/ssl/ssl_engine_pphrase.c` (`pphrase_array_clear`): cleanse each passphrase string and pointer array with `OPENSSL_cleanse()` instead of `memset()` on pointers only.
    - `modules/proxy/proxy_util.c` (`ap_proxy_cookie_reverse_map`): guard overlapping `path=`/`domain=` offsets so negative `ptrdiff_t` cannot be passed to `memcpy()`.
    - `modules/proxy/ajp_msg.c`: fixed off-by-one bounds check in `ajp_msg_get_string()` (`size + 1 > max_size - start`) and partial-line bounds in `ajp_msg_dump()`.
    - `modules/aaa/mod_auth_digest.c`: strict `apr_isxdigit`/`ERANGE`/non-negative check on `nc` and removed expected secret `hash` from invalid-nonce error log.
    - `modules/mappers/mod_vhost_alias.c`: removed `name - 1` pointer-before-start UB in `vhost_alias_interpolate()`.
    - `modules/filters/mod_deflate.c` (`inflate_out_filter`): fixed `char` sign-extension in `EXTRA_FIELD`, `len < 2` bounds, and `size_t` underflow in `ORIG_NAME`/`COMMENT`/`HEAD_CRC`.
    - `modules/proxy/mod_proxy_connect.c`: added `if (!uri.hostname)` check after `apr_uri_parse_hostinfo()`.
    - `modules/ssl/ssl_scache_shmcb.c`: prevented division by zero when `num_idx < 2`.
  - Verified `0` C compiler warnings, Full RELRO, symbol isolation, and HTTP 200 on `prefork` in Debian 7 VM.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.0943`

- `apache2` (`2.2.22-20+amaxcz.20261211.0943`):
  - Backported `CVE-2024-38477` (`mod_proxy`: NULL `uri->hostname` check in `ap_proxy_determine_connection()` and `ap_proxy_http_request()`).
  - Backported `CVE-2026-48005`, `CVE-2026-73636`, `CVE-2026-73637` (`mod_auth_digest`: per-nonce `last_nonce_time`/`nonce_count` tracking via `client_update_nonce()` only after full verification, `client_lock` scope fixes, `opaque_lock` unlock fix in `gen_client()`, `gc()` empty-bucket guard, 503 on client allocation failure, and 401/407 `Authentication-Info` guard) while keeping Apache 2.2 `AuthDigestQop` and `AuthDigestNonceFormat` directives intact.
  - Verified clean build (`0` C compiler warnings), ABI/Full RELRO/symbol isolation, `prefork` and `itk` config tests, `mod_php5` compatibility, and HTTP 200 on `prefork`.

## 2026-12-11 — Wheezy `apache2 2.2.22-20+amaxcz.20261211.0626` & `apr-util 1.4.1-3+deb7u1+amaxcz.20261211.0430`

- `apr-util` (`1.4.1-3+deb7u1+amaxcz.20261211.0430`):
  - Statically linked `expat 2.11.0` (`-DXML_DEV_URANDOM`) and `openssl 1.1.1w` (`no-shared no-dso`).
  - Backported `CVE-2022-25147`, `CVE-2025-49506`, `CVE-2026-32327`, `CVE-2026-34502`, plus `openssl-1.1.1-support.patch`.
  - Enabled Full RELRO (`-Wl,-z,now`); `make check` passed.

- `apache2` (`2.2.22-20+amaxcz.20261211.0626`):
  - Statically linked `pcre 8.45`, `zlib 1.3.2`, and `openssl 1.1.1w` with `-fvisibility=hidden`, `--exclude-libs`, SSP, `_FORTIFY_SOURCE=2`, and Full RELRO (`-Wl,-z,now`).
  - Applied 29 CVE patch files (35 unique CVEs), keeping `MODULE_MAGIC_NUMBER_MAJOR = 20051115` and `struct request_rec` layout unchanged (`CVE-2024-38476` trust flag stored in `r->notes`).
  - Fixed `mod_ssl.so` runtime symbol resolution against OpenSSL 1.1.1w (`HAVE_SSL_RAND_EGD` guarded by `#ifndef OPENSSL_NO_EGD`; `ssl_util_thread_setup` guarded by `OPENSSL_VERSION_NUMBER < 0x10100000L`).
  - Added `fix-warnings-openssl-1.1.1.patch`, `fix-warnings-core-and-mpm.patch`, and `fix-warnings-modules.patch`, bringing C compiler warnings down from 46 to 0 across all four MPMs and modules.
  - Verified package upgrade over `2.2.22-13+deb7u14`, `apache2ctl -t`, `service apache2 restart`, HTTP 200 response on `prefork`, `-V` and `-t` across all 4 MPMs (`prefork`, `worker`, `event`, `itk`), `apache2-utils`, `suexec`, and `libapache2-mod-php5` (`5.4.45-0+deb7u30+amaxcz.20261024.0150`).
