# Hardening and Code-Audit Fixes

Beyond upstream CVE backports, the `apache2` 2.2.22 tree includes compiler/linker hardening, warning cleanups across all four MPMs, 16 targeted code-audit fixes in `patches/apache2/hardening-audit-fixes.patch`, and shared-memory `nonce-count` tracking in `patches/apache2/mod_auth_digest-shm-rmm.patch`.

## 1. Compiler, Linker, and Visibility Hardening

- **Static dependency isolation (`/opt/*-static`):** `expat 2.11.0` (+4 CVE PRs and `SYS_getrandom` fallback), `pcre 8.45`, `zlib 1.4`, and `openssl 1.1.1zh` (+4 backports) are built with `-O2 -fPIC -fvisibility=hidden -fstack-protector --param=ssp-buffer-size=4 -D_FORTIFY_SOURCE=2`.
- **No symbol leaks across DSOs:** `apache2` and its modules link static archives with separate `-Wl,--exclude-libs,<archive>` flags (Wheezy GNU `ld` does not accept a comma-separated list in one flag) so `pcre_*`, `SSL_*`/`EVP_*`/`CRYPTO_*`, and `deflate`/`inflate` symbols are never re-exported.
- **Full RELRO:** `LDFLAGS` includes `-Wl,-z,now` alongside `-Wl,-z,relro` (verified via `BIND_NOW` in `readelf -d` on `apache2` and `mod_ssl.so`).
- **Zero compiler warnings:** `fix-warnings-openssl-1.1.1.patch`, `fix-warnings-core-and-mpm.patch`, and `fix-warnings-modules.patch` resolve unused variables, uninitialized paths, format/cast issues, and OpenSSL 1.1.1 deprecations across all four MPMs (`prefork`, `worker`, `event`, `itk`), modules, `ab`, and `suexec`.

## 2. Code-Audit Fixes (`hardening-audit-fixes.patch`)

These fixes address memory safety, integer bounds, thread initialization races, and sensitive-data scrubbing identified during source audits of `patched-source`:

### TLS and Credential Scrubbing

- **`modules/ssl/ssl_engine_kernel.c` (`ssl_callback_SSLVerify_CRL`):** Fixed `X509_OBJECT` leaks when `!mctx->crl` or when the issuer CRL lookup returns nothing, eliminated a double-free/use-after-free on the second CRL lookup, and added `NULL` checks for `X509_OBJECT_new()` / `BIO_new()` plus a non-negative bounds check before `buff[n] = '\0'` after `BIO_read()`.
- **`modules/ssl/ssl_engine_io.c` (`ssl_io_filter_register`):** Moved `init_bio_methods()` out of lazy connection-time initialization into single-threaded module registration, removing a data race under threaded MPMs (`worker`, `event`).
- **`modules/ssl/ssl_engine_pphrase.c` (`pphrase_array_clear`):** Cleanses each passphrase string and the pointer array with `OPENSSL_cleanse()` before clearing references, instead of `memset()` on pointers only.
- **`modules/ssl/ssl_scache_shmcb.c`:** Guarded against division by zero when `num_idx < 2`.
- **`modules/ssl/ssl_util.c` (`ssl_asn1_table_set`, `ssl_asn1_table_unset`):** Added `length <= 0` and `malloc() == NULL` checks when storing ASN.1 entries, and added `OPENSSL_cleanse()` before `free(asn1->cpData)` on removal.
- **`modules/aaa/mod_auth_basic.c` (`authenticate_basic_user`):** Added `auth_basic_secure_bzero()` (using `volatile unsigned char *`) to scrub the decoded Basic authentication password in `r->pool` immediately after `provider->check_password()` completes.
- **`modules/aaa/mod_auth_digest.c`:** Enforced strict `apr_isxdigit()` / `ERANGE` / non-negative validation on the `nc` nonce-count field, and removed the expected secret `hash` from the invalid-nonce error log.

### Proxy, AJP, Cache, and Filters

- **`modules/proxy/proxy_util.c` (`ap_proxy_cookie_reverse_map`):** Added offset ordering checks around `path=` and `domain=` rewriting so overlapping or reversed pointers cannot pass a negative `ptrdiff_t` length to `memcpy()`.
- **`modules/proxy/mod_proxy_connect.c`:** Added `if (!uri.hostname)` validation after `apr_uri_parse_hostinfo()`.
- **`modules/proxy/mod_proxy_balancer.c` (`set_balancer_param`):** Replaced raw `isspace()` calls on signed `char` values with `apr_isspace()` to avoid undefined behavior on negative byte values.
- **`modules/proxy/mod_proxy.c` (`set_proxy_timeout`):** Replaced unchecked `strtol(str, NULL, 10)` with strict `errno`, `endptr`, optional trailing whitespace, and non-negative bounds checks.
- **`modules/proxy/ajp_msg.c` (`ajp_msg_get_string`, `ajp_msg_dump`):** Fixed an off-by-one bounds check (`size + 1 > max_size - start`) when reading strings and clamped partial-line bounds in packet dumps.
- **`modules/cache/mod_mem_cache.c` (`set_max_cache_size`, `set_max_object_count`):** Added an `APR_SIZE_MAX / 1024` overflow guard before multiplying KiB to bytes, and rejected `val == 0 || val > INT_MAX` before narrowing `apr_size_t` to `int`.
- **`modules/cache/cache_cache.c` (`cache_init`):** Added `NULL` checks for `malloc(sizeof(cache_cache_t))`, `cache_hash_make()`, and `cache_pq_init()` with proper cleanup on allocation failure.
- **`modules/filters/mod_deflate.c` (`inflate_out_filter`):** Fixed signed `char` sign-extension when reading gzip `EXTRA_FIELD` lengths, checked `len < 2`, and prevented `size_t` underflow in `ORIG_NAME`, `COMMENT`, and `HEAD_CRC` header skipping.
- **`modules/mappers/mod_vhost_alias.c` (`vhost_alias_interpolate`):** Removed a `name - 1` pointer-before-buffer-start undefined behavior edge case.

## 3. `mod_auth_digest` Shared-Memory Support (`mod_auth_digest-shm-rmm.patch`)

Upstream Apache 2.2.22 disabled shared memory in `modules/aaa/mod_auth_digest.c` (`#undef APR_HAS_SHARED_MEMORY` / `#define APR_HAS_SHARED_MEMORY 0`) because `apr_rmm` offset-to-pointer conversion was unfinished, leaving `AuthDigestNcCheck On` unsupported.

To enable cross-process `nonce-count` replay protection without linker warnings or `/tmp` races:
- Removed the `#undef`/`#define APR_HAS_SHARED_MEMORY 0` override.
- Initialized `client_rmm` with `apr_rmm_init()` and destroyed it cleanly in `cleanup_tables()` before `apr_shm_destroy()`.
- Converted `client_list`, `opaque_cntr`, `otn_counter`, `add_client()`, and `gc()` to use `apr_rmm_addr_get()` and `apr_rmm_offset_get()` instead of casting `apr_rmm_off_t` offsets directly as pointers.
- Replaced `tmpnam()` with anonymous `apr_shm_create(..., NULL, ctx)` and `apr_global_mutex_create(..., NULL, APR_LOCK_DEFAULT, ctx)`, setting worker permissions via `unixd_set_global_mutex_perms()`.
- Verified live in the Debian 7 VM with `AuthDigestNcCheck On`: normal `curl --digest` requests return `HTTP 200`, while replaying the same `Authorization` header with `nc=00000001` is rejected with `401`.

## 4. Second-Pass Code-Audit Fixes (`hardening-audit-fixes-2.patch`)

- **AJP Parser (`ajp_msg.c`, `ajp_header.c`):** Bounded `ajp_msg_get_uint32/16/8`, `ajp_msg_get_string`, and `ajp_msg_get_bytes` against `msg->len` (and verified trailing `'\0'` for strings) to prevent cross-request buffer leaks and OOB reads; returned `rc` instead of `NULL` `r->headers_out` on truncated `SEND_HEADERS` in `ajp_unmarshal_response()`.
- **Proxy (`proxy_util.c`, `mod_proxy_ftp.c`):** Prevented `%00` truncation (`ch != 0`), slice over-reads (`i + 2 >= len`), and signed `char` UB in `ap_proxy_canonenc()`; moved `forward_info` to `r->pool` with `volatile` cleanup of `proxy_auth` and cleared `conn->forward` on reuse in `ap_proxy_determine_connection()`; guarded `n > 0` before `ctx->buffer[n - 1]` in `proxy_send_dir_filter()`.
- **SSL/TLS (`ssl_expr_scan.l/.c`, `ssl_util_ssl.c`, `ssl_engine_io.c`, `ssl_engine_rand.c`, `ssl_engine_init.c`):** Added `caStr[2048]` bounds check in `yylex()`; rejected embedded `\0` in `SSL_X509_getCN()`; switched `SSLProxyCheckPeerCN` to `X509_check_host()` under OpenSSL `1.1.1+` (enabling SAN/wildcard checks with proper `X509_free()`); added `readbytes < 0` and 64-bit comparison in `ssl_io_filter_input()`; replaced uninitialized `stackdata` seeding with `RAND_poll()`; routed `ssl_init_ctx_cert_chain()` errors through `ssl_log_ssl_error()`.
- **Auth / LDAP (`mod_authnz_ldap.c`, `util_ldap.c`, `mod_authn_file.c`, `mod_auth_digest.c`):** Added `reqs_arr` `NULL` check, blank `r->user` / `sent_user` guards, and locked `sec->groupattr` init in `mod_authnz_ldap`; added `volatile` scrubbing for `ldc->bindpw` and `mod_authn_file` line buffers; synchronized `*otn_counter` with `opaque_lock`, verified `digest_consttime_equals()` before decoding `nonce_time`, and required `*endptr == '\0'` on `nc` in `mod_auth_digest`.
- **Core, Filters, Cache, and Support (`mod_substitute.c`, `cache_cache.c`, `server/util.c`, `http_filters.c`, `unixd.c`, `mod_cern_meta.c`, `util_script.c`, `util_pcre.c`, `mod_dumpio.c`, `htpasswd.c`, `mod_usertrack.c`):** Guarded zero-length regex loops and `ap_pregsub()` `NULL` in `do_pattmatch()`; guarded empty-cache eviction `NULL` in `cache_insert()`; enforced exact token length in `ap_find_token()`; rejected unknown `Transfer-Encoding` with `Content-Length` and leading `+`/whitespace in `Content-Length` (`ap_http_filter()`); replaced `atoi()` with `apr_strtoi64()` in `set_group_privs()`; replaced `l + strlen(l) - 1` pointer-before-start UB; added `INT_MAX` bounds in `ap_regexec()`; checked `nbytes < APR_SIZE_MAX` / `malloc() == NULL` and escaped output in `mod_dumpio`; switched `htpasswd` salt generation and `mod_usertrack` cookies to `apr_generate_random_bytes()`.

## 5. Third-Pass Compiler & Sanitizer Fixes (`hardening-audit-fixes-3.patch`)

- **`modules/metadata/mod_unique_id.c` (`gen_unique_id`):** Replaced the non-atomic `cur_unique_id.counter` read-modify-write caught live by ThreadSanitizer under `worker` MPM with `apr_atomic_inc32(&unique_id_counter)`.
- **`server/util_pcre.c` (`ap_regexec`):** Removed the `((ap_regex_t *)preg)->re_erroffset = (apr_size_t)(-1)` write on shared compiled `const ap_regex_t *` patterns, eliminating a live ThreadSanitizer data race across worker threads.
- **`modules/ssl/ssl_engine_config.c` (`ssl_cmd_SSLRenegBufferSize`):** Replaced `atoi(arg)` + `< 0` on unsigned `apr_size_t` with strict `apr_strtoi64()` validation (`errno`, `*endp == '\0'`, `0..APR_SIZE_MAX`).
- **`include/http_core.h`, `server/core.c`:** Changed `content_md5 : 2` from `signed int` to `unsigned int` so `conf->content_md5 = 2` is not truncated to `-2`, and clarified `strcmp(cmd->path, "/") != 0`.
- **`modules/generators/mod_status.c`:** Fixed `proc_tcs = proc_tcs;` self-assignment typo to `proc_tcs = tmp_tcs;`.
- **`modules/metadata/mod_headers.c`, `modules/cache/cache_util.c`:** Replaced `tag->arg = '\0';` with `NULL`, and sized `enc_table[65]` to include the NUL terminator.
- **`modules/cache/mod_mem_cache.c` (`store_body`):** Protected `obj->complete = 1;` writes with `sconf->lock`, matching `open_entity()`, so concurrent readers cannot observe a completed cache object before its headers/payload are published.

## 6. Ubuntu 26.04 Sanitizer & Valgrind Methodology and Findings

To validate `patched-source` beyond Wheezy's GCC 4.7 toolchain, `.github/workflows/sanitizer-check.yml` builds Apache 2.2.22 statically (`--enable-modules=all --enable-mods-shared=none`) against `-O1 -g` static `pcre 8.45`, `zlib 1.4`, and `openssl 1.1.1zh` in `ubuntu:26.04` containers (`--cap-add=SYS_PTRACE --security-opt seccomp=unconfined`, `setarch x86_64 -R`), then runs `scripts/test_sanitizers.py`:

- **Configurations tested:**
  - `gcc-asan-ubsan`: `gcc` (`prefork`, `-fsanitize=address,undefined`, LeakSanitizer enabled on `SIGTERM`).
  - `clang-asan-ubsan`: `clang` (`prefork`, `-fsanitize=address,undefined`, LeakSanitizer enabled on `SIGTERM`).
  - `clang-tsan-worker`: `clang` (`worker` MPM, `-fsanitize=thread`).
  - `clang-tsan-event`: `clang` (`event` MPM, `-fsanitize=thread`).
  - One-time `-O0 -g` + `valgrind --tool=memcheck --track-origins=yes` and `-O2 -g` warning-sweep pass (`o0-valgrind-and-o2`).
- **Live test workload (`scripts/test_sanitizers.py`):**
  - Pipelined HTTP/1.1 requests, `X: 1` header validation, `Content-Length: +5` (`400`), unknown `Transfer-Encoding` + `Content-Length` (`400`), overlapping `Range` (`206`).
  - TLS/HTTPS via `mod_ssl` (OpenSSL 1.1.1zh) + concurrent `ab -n 100 -c 10`.
  - Basic auth and Digest auth with `AuthDigestNcCheck On` (valid `200`, replay `401`, sequential `nc=2..5`, and 4-thread concurrent fresh-nonce burst).
  - HTTP reverse proxy (`mod_proxy_http`), AJP13 (`mod_proxy_ajp`) + malformed truncated/OOB AJP response fuzzing (`500/502/503`).
  - `mod_substitute` zero-length regex (`a*`), `mod_autoindex` (`ScanHTMLTitles`), SSI (`mod_include`), `mod_cgi` `Proxy:` header stripping (`HTTP_PROXY=UNSET`), `mod_dav` `OPTIONS`, `mod_mem_cache`, and clean foreground `SIGTERM` shutdown.
- **Findings and documented suppressions:**
  - **Fixed in `hardening-audit-fixes-3.patch`:** live TSan data races in `mod_unique_id` (`gen_unique_id`), `server/util_pcre.c` (`ap_regexec` `re_erroffset`), and `mod_mem_cache.c` (`obj->complete`).
  - **Upstream architectural notes / suppressions in `test_sanitizers.py`:**
    - `tsan.supp`: `ap_update_child_status_from_indexes` (scoreboard), `cached_explode` (Apache's intentional lock-free seqlock time ring buffer in `server/util_time.c`), `listener_thread` / `requests_this_child`, and `signal_threads` (`workers_may_exit` on `SIGTERM`), plus `report_thread_leaks=0` for unjoined worker threads on fast `SIGTERM`.
    - `lsan.supp`: `ssl_asn1_table_set` (4 one-time `mod_ssl` startup allocations, ~2 KiB).
    - `valgrind.supp`: `RAND_DRBG_*` conditional/value checks triggered by `mod_ssl`'s `ssl_rand_seed()` mixing uninitialized stack bytes into OpenSSL entropy.
    - `-O2` GCC 15 warning note: `modules/dav/fs/dbm.c:334` (`-Wformat-overflow` on `sprintf(nsbuf, "%ld", ns_id - 1)` if `ns_id` were ever negative) and `-Wextra` fallthrough/initializer notices in upstream 2.2 code.

## 7. Fourth-Pass Source-Audit Fixes (`hardening-audit-fixes-4.patch`)

- **`modules/proxy/ajp_header.c` (`ajp_parse_data`):** Guarded `msg->len < 8` before subtracting `AJP_HEADER_LEN + AJP_HEADER_SZ_LEN + 1 + 1`, eliminating an unsigned 16-bit underflow (`expected_len = 65535` on 7-byte messages) that could leak up to 64 KiB of heap memory.
- **`modules/proxy/ajp_msg.c` (`ajp_msg_peek_uint16`, `ajp_msg_peek_uint8`):** Fixed off-by-one bounds checks (`(msg->pos + 1) > msg->len` and `msg->pos > msg->len`) against `msg->len`.
- **`modules/generators/mod_autoindex.c`:** Rejected `NameWidth < 5` and `DescriptionWidth < 12` (including `0` / non-numeric `atoi()` results) so `output_directories()` cannot pass negative lengths to `memcpy()`.
- **`modules/generators/mod_cgid.c` (`cgid_server`):** Checked `unixd_setup_child()` return status and aborted daemon startup if dropping root privileges fails.
- **`modules/proxy/mod_proxy_ftp.c`:** Guarded `strcat(ctx->buffer, "\n")` against a 1-byte overflow past `ctx->buffer` when long listing lines lack CR/LF.
- **`modules/filters/mod_deflate.c`, `modules/proxy/mod_proxy_http.c`, `server/core_filters.c`:** Checked `apr_bucket_read()` return values before feeding `data`/`len` to zlib, temporary files, or brigades, and registered `deflate_ctx_cleanup()` on `r->pool` in `deflate_in_filter`.
- **`modules/ssl/ssl_engine_kernel.c` (`renegotiate_quick`):** Freed `cert` and any locally created `cert_stack` on all exit paths and checked `X509_STORE_CTX_new()` for `NULL`.
- **`modules/ssl/ssl_engine_pphrase.c`:** Replaced `memset()` before return with `OPENSSL_cleanse()`.
- **`support/ab.c`, `modules/proxy/mod_proxy_balancer.c`, `modules/dav/fs/dbm.c`:** Switched `strcpy()` of CLI `-T`/`-X` options to `apr_cpystrn()`, compared `balancer_nonce` in constant time, and widened `dav_build_key()` `nsbuf` to 32 bytes with `apr_snprintf()`.

## 8. Dependency Refresh, Blind-Spot Hardening & `libapache2-mod-rpaf`

- **Static `zlib 1.4`:** Upgraded from `1.3.2` with `-std=gnu99` (required so GCC 4.6/4.7 exposes C99 `vsnprintf()` in `gzguts.h`) and `contrib/` excluded, closing `CVE-2026-85091`, `THM-ZLIB-001`, `TOB-ZLIB-004`/`013`/`014`, and scanner hygiene for `CVE-2026-4738`.
- **Static `Expat 2.11.0` (`patches/expat/`):** Backported 4 post-release upstream PRs (`#1535` `CVE-2026-141595`, `#1537` `CVE-2026-137992`, `#1542` `CVE-2026-139881`, `#1545` `CVE-2026-141596`) and added `05-sys-getrandom-fallback.patch` (`SYS_getrandom` `318`/`355` fallback for `glibc 2.13/2.15` headers) so Expat uses `getrandom(GRND_NONBLOCK)` on backported `3.17+`/`5.15`/`6.8`/`7.0` kernels while falling back to `/dev/urandom` on `ENOSYS` on `3.2` kernels.
- **Static `OpenSSL 1.1.1zh` + 3.5.9/3.5.10 backports (`patches/openssl/`):** Switched to `kzalewski/openssl-1.1.1zh` built with `no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp` (cutting off DTLS/CMS/SM2 post-EOL attack surface by VEX) plus 4 manual backports (`CVE-2026-35189`, `CVE-2026-54872`, `CVE-2026-75806`, `CVE-2026-107496`). Porting Apache 2.2.22 to OpenSSL 3.5 LTS was rejected because GCC 4.6/4.7 lacks C11 `<stdatomic.h>` and OpenSSL 3.x drops legacy `ENGINE`/DH APIs relied upon by `mod_ssl` 2.2.
- **`server/util_pcre.c` (`pcre-redos-limits.patch`):** Initialized a stack-local `pcre_extra` (`match_limit = 250000`, `match_limit_recursion = 10000`) in `ap_regexec()` and mapped `PCRE_ERROR_RECURSIONLIMIT` to `AP_REG_ESPACE` without altering `struct ap_regex_t` ABI `20051115`.
- **`support/htcacheclean.c` (`CVE-2026-130902.patch`):** Backported `-u <user>` and root refusal from Apache `2.4.72` (commit `5e6376343c` / PR `#1191`) and updated `/etc/init.d/apache2` `start_htcacheclean` to pass `-u"${HTCACHECLEAN_USER:-www-data}"`.
- **`modules/ssl/` (`CVE-2026-140065.patch`):** Recorded `verified_depth` on `SSLConnRec` and enforced per-directory `SSLVerifyDepth` on every request in `ssl_hook_Access()`.
- **`mpm-itk` (`2.2.17-01`):** Verified `CVE-2011-1176` (`AssignUserID` fallback) and `setgid()` / `initgroups()` / `setuid()` return checks are already present in the Wheezy/Precise `mpm-itk` tree.
- **`libapache2-mod-rpaf` (`0.8.4-2+amaxcz.*` Wheezy / `0.8.4-1+amaxcz.*` Precise, `patches/mod_rpaf/`):** Integrated `gnif/mod_rpaf 0.8.4` with Full RELRO, backward-compatible `0.6` directive aliases (`RPAFenable`, `RPAFsethostname`, `RPAFproxy_ips`, `RPAFheader`), `apr_pstrdup` before `strsep()`, keep-alive `rpaf_https` / IPv6 `apr_sockaddr_t` / `c->remote_host` cleanup fixes, thread-safe `worker`/`event` MPM handling, and `<IfModule rpaf_module>` in `rpaf.conf`.

## 9. Passes 5–7 Fixes (`hardening-audit-fixes-5/6/7/8.patch` & Additional CVEs)

- **Additional CVEs:** Backported `CVE-2026-56153` (`mod_charset_lite`), `CVE-2026-56154` (`mod_dav_fs` lock), `CVE-2026-42356` (`AddType`/`SetHandler` trust), `CVE-2026-42528` (`ap_proxy_canonenc`), and `CVE-2026-121991` (`mod_ssl` unexpected client cert rejection).
- **Pass 5–7 hardening:** Closed `mod_deflate` NULL/bounds checks, `mod_proxy_scgi` `apr_size_t readlen` signedness OOB read, `ap_read_request` / `mod_proxy_ajp` early `HTTP/1.0 Transfer-Encoding` & `Content-Length` framing validation, `mod_proxy_connect` `POLLHUP`/`POLLERR` busy-loop + timeout + `AllowCONNECT` order, `mod_substitute` `apr_brigade_pflatten`/`apr_bucket_read` checks + 1 MiB line/expansion limits, `mod_ssl` opt-in `+TLSv1.3` (excluded from default `SSL_PROTOCOL_ALL` to preserve per-dir `SSLVerifyClient`) + `SSL_CTX_new` NULL check + native OpenSSL 1.1.0+ auto-ECDH, `mod_disk_cache` `apr_file_read_full`/`apr_file_close` checks, `mod_proxy_balancer` `PROXY_THREAD_LOCK`, `htpasswd`/`htdbm` `mkrecord` off-by-one + CSPRNG salt + `secure_zero`, `ab -f TLS1*` version pinning, and `suexec` `strtoul()`.
