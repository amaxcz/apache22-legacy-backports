# Changelog

Here we track the security fixes, compatibility work, and maintenance updates made to Apache 2.2 and its bundled libraries in the [github.com/amaxcz/apache22-legacy-backports](https://github.com/amaxcz/apache22-legacy-backports/) project.

## History

- [2026-12-23](#2026-12-23)
- [2026-12-22](#2026-12-22)
- [2026-12-20](#2026-12-20)
- [2026-12-18](#2026-12-18)
- [2026-12-17](#2026-12-17)
- [2026-12-16](#2026-12-16)
- [2026-12-15](#2026-12-15)
- [2026-12-14](#2026-12-14)
- [2026-12-12](#2026-12-12)
- [2026-12-11](#2026-12-11)
- [2026-12-10](#2026-12-10)

## 2026-12-23

### Audit follow-up

- Fixed timeout parsing for millisecond (`ms`) and minute (`mi`) suffixes so valid values are accepted without reading past the string terminator.
- Fixed a crash in `mod_cache` when matching wildcard `scheme://*` rules against requests without a hostname.
- Restored `DBDPersist Off` support and cleared connection-pool memory before retrying failed database initialization in `mod_dbd`.
- Fixed inverted `LRU`/`GDSF` eviction algorithm selection in `mod_mem_cache`.
- Disabled `mod_mem_cache`'s `fd` provider under threaded MPMs (`worker`/`event`) to prevent corrupted responses while keeping `prefork` behavior unchanged.
- Stopped `mod_proxy_ajp` and `mod_deflate` from silently swallowing read errors when partial data remains in a brigade.
- Fixed repeated cleanup of closed child input descriptors in `mod_ext_filter`, rejected `ExtFilterDefine` rules missing `cmd=`, and guarded error-path cleanup in `mod_proxy_ftp` and `mod_asis`.
- Restored OpenSSL < 1.1.0 compilation for certificate chain loading, fixed `SSLFIPS` server-config selection, and preserved decrypted TLS data on `APR_EOF`/`APR_EAGAIN`.
- Initialized SSL mutex child-init failure state before use, preventing silent failures in session-cache locking.
- Zero-initialized worker status buffers before copying them to the shared scoreboard and fixed cache-lock cleanup ordering to avoid a self-deadlock on error paths.
- Fixed `CacheLockMaxAge` integer validation, `RewriteLog` timezone formatting, `htpasswd -n` trailing newlines, and `htcacheclean` error-logging guards in daemon mode.
- Closed connections cleanly on any post-header error bucket so clients cannot mistake aborted chunked responses for complete ones.
- Fixed blocking input reads in `mod_ext_filter` so buffered external filters do not truncate proxied request bodies.
- Enabled sendfile for `CacheFile` handles in `mod_file_cache` to avoid concurrent file-offset races under emulated sendfile.
- Fixed duplicate poll-event handling in the `event` MPM, graceful-stop exit checks in `prefork`, and preserved pending shutdown signals across restarts in `worker`.
- Bounded `RewriteMap prg:` discard loops while holding `RewriteLock`, flushed buffered data before metadata in `mod_charset_lite`, widened SSL session timestamp handling beyond 2038, bracketed IPv6 literals in proxy `CONNECT` requests, and clamped `RLimit*` soft limits to the hard limit.
- Added report-only static analysis (`gcc -fanalyzer` and Clang `scan-build`) and an opt-in full-stack Clang MSan job (with OpenSSL `no-asm`) to the sanitizer workflow.
- Documented intentional legacy DH parameter compatibility and accepted `mod_cgid` process-cleanup trade-offs.
- Fixed `<VirtualHost>` inheritance for `HttpProtocolOptions` settings (`Allow0.9`, conformance mode, and allowed HTTP methods).
- Deleted discarded data buckets after end-of-connection markers in the HTTP output error filter instead of leaking them.
- Fixed `mod_mime_magic` content detection for files smaller than 64 bytes and rules near the end of a file by checking each magic entry's required field width.
- Fixed `RedirectMatch` escaping so only the URI path is percent-encoded, preserving IPv6 literals, query strings, fragments, and authority fields.
- Guarded HTTP method bitmask shifts in `mod_authz_host` and narrow column widths in `mod_autoindex` against undefined behavior and unsigned underflow.
- Fixed an uninitialized stack read for short AJP request header names starting with `A`.
- Zero-initialized file metadata before SSL path checks and returned `NULL` on failed proxy request host parsing instead of leaving uninitialized values.
- Guarded against `NULL` tag names in SSI `if`/`elif` directives, `NULL` route strings in balancer debug logging, and missing hostnames in `mod_cache` leading-dot host matching.
- Guarded default config path resolution in `-C`/`-c` startup handling against `NULL` and passed through subsequent brigades in the HTTP header filter after headers have already been sent.
- Initialized status handling in `htdigest` before reading entries so an early interrupt cannot inspect an uninitialized status code.
- Added explicit initializers and defensive guards in listener removal, PCRE match copying, filter-chain insertion, core output filtering, URI scheme comparison, SSL verify configuration handling, and `mod_so` DSO path tracking.
- Zero-initialized AJP header normalization buffers and `mod_expires` output pointers, and added defensive `NULL` guards in `mod_filter`, `mod_autoindex`, `mod_rewrite`, `mod_negotiation`, HTTP basic header emission, and listener setup.
- Checked `dav_fs_dir_file_name()` errors in WebDAV filesystem copy/move/delete state handling, guarded `dav_fs_do_refresh()` and `mod_negotiation`/`mod_ssl` initialization against `NULL`, and explicitly `NULL`-initialized resource pointers in `mod_dav`.
- Added explicit `NULL` checks after `dav_get_resource()` calls in `mod_dav`, cleaning up the destination subrequest on failure.
- Added remaining `NULL` guards for WebDAV error/document/response pointers and fixed a `const` qualifier assignment in `rotatelogs`.
- Zero-initialized the `mod_ssl` expression parser state stack and added a `NULL` buffer guard in the expression scanner.
- Annotated `ssl_pphrase_die()` as `noreturn`, zero-initialized `mod_imagemap` coordinate arrays, and added remaining `NULL` guards in `mod_mem_cache`, `mod_substitute`, `mod_ssl` DBM cache setup, and HTTP response header checking.
- Added an unreachable `exit(1)` after `ssl_die()` in `ssl_pphrase_die()` and checked HTTP response header value pointers before entering the validation loop.
- Added a `default` error exit in gzip header parsing (`mod_deflate`), guarded empty buffers in SSI argument parsing (`mod_include`), and saved the original header value pointer before rewriting folded headers (`http_filters`).
- Zero-initialized relocated `mod_ssl` expression parser stacks before copying existing states.
- Scoped a GCC 10+ analyzer diagnostic suppression solely to the zero-initialized Bison stack relocation call in `mod_ssl`.
- Added explicit `NULL` and bounds checks around `YYCOPY` and `YYSTACK_RELOCATE` in `mod_ssl` expression parsing while keeping the fast `__builtin_memcpy` path on GCC.
- Zero-initialized the Bison semantic value stack (`yyvsa`) before parsing expressions in `mod_ssl`.
- Explicitly zeroed the Bison state stack (`yyssa`) with `memset` alongside `yyvsa` before entering the parser loop in `mod_ssl`.
- Checked `yysize` against the pre-doubling stack capacity (`yyoldsize`) before allocating and relocating `mod_ssl` expression parser stacks.

## 2026-12-22

### Audit follow-up

- Added checks and cleanup for authentication and LDAP cache failure paths, DAV property database sizing, cache and filter state, HTTP request lengths, CGI/CGID errors, proxy response handling, SSL BIO callbacks and session-cache iteration, worker pool teardown, scoreboard sizing, and support-tool error handling. AutoIndex handles a missing subrequest core filter through its existing fallback; the memory-cache file-range guard reads range metadata from the APR bucket.
- Prevented shell pathname expansion from changing whitespace-separated `htcacheclean` options and removed duplicate invocations from the cron smoke checks.
- Removed tracked `.orig` source backups and made the patched-source verifier compare the complete replayed tree.
- Kept the pinned Apache-Test suite, its fixtures, configuration, and port assignments unchanged.

## 2026-12-20

### Runtime and release checks

- Restored the published `util_ldap_state_t` layout and checked initialization of the main server and virtual-host LDAP state.
- Fixed a trailing escape read in FTP path scanning, gzip input bucket handling and allocator cleanup, AJP error status propagation, and proxy response-header handling.
- Synchronized freshness metadata reads for the `fd` cache provider, bounded disk-cache directory settings, and checked AJP message copy capacity.
- Required all seven sanitizer matrix jobs for the release gate and selected Wheezy and Precise fallback packages as one revision-matched pair.
- Fixed confirmed disk-cache publication failures, synchronized LDAP status snapshots, bounded type-map body parsing, AJP retry state, TLS shutdown handling, authentication alias validation, RewriteMap random selection, blocking filter progress, event-MPM cleanup order, DAV token and PUT errors, balancer route boundaries, SSL object cleanup, and echo brigade lifetime.
- Added packaged ITK checks for both `AssignUserID` credential pairs and made Debian ITK overlay application reject fuzz.

## 2026-12-18

### Source audit fixes

- Corrected reverse mapping of repeated `Path` and `Domain` cookie attributes so the last real attribute is selected without matching text inside another attribute value.
- Synchronized LDAP cache lifetime and lookup keys, validated cached attribute arrays, and escaped cache status fields before HTML output.
- Corrected cache freshness parsing and arithmetic, DAV lock-list cleanup, proxy worker accounting, FTP address initialization, and request-body boundary handling.
- Fixed request-pool metadata lifetime, filter flush/error propagation, CGI/CGID cleanup, TLS renegotiation handling, and checked support-tool input and I/O paths.
- Kept the CGI daemon PID valid until APR finishes subprocess cleanup, preventing graceful restarts from signaling unrelated processes.
- Made Apache patch-series application strict and consistent across package and diagnostic builds; repaired scheduled release fallback selection and preserved the configured htcacheclean user in its init script.
- Fixed audited resource and lifetime handling in the event MPM, TLS filters, proxy mapping, DAV locks, cache storage, listener cleanup, HTTP trailers, and directory subrequests; added bounds and error checks to MIME magic, negotiation, AJP diagnostics, CGI, status output, and support tools.
- Corrected a missed HTTPS-only allocation cleanup in ApacheBench and removed unsafe world-writable permissions from sanitizer workspaces, profile outputs, and test credentials.

## 2026-12-17

### Test coverage and profiling

- Made the pinned Apache-Test suite required after the focused regression tests in every selected sanitizer and profiling job, including the ordinary push/PR matrix. Removed the separate opt-in switch; long diagnostic jobs remain manual.
- Seeded APR 1.4.6's legacy `getaddrinfo` and `getnameinfo` configure probes in sanitizer dependency builds after validating IPv6 loopback resolution directly. The short matrix now also requires `APR_HAVE_IPV6=1` for every APR profile.
- Installed glibc debug symbols before Heaptrack profiling and added complete folded stack exports of bytes remaining at trace end to both the focused-suite and Apache-Test artifacts. These reports preserve unresolved stacks for review without adding project suppressions or a leak-byte threshold.
- Fixed ApacheBench TLS retries after Apache-Test exposed duplicate handling of stale poll events: the old SSL session and socket are now released before reconnecting, and events from a closed connection cannot be applied to its replacement.
- Kept ApacheBench's Apache-Test smoke target on IPv4 loopback because the harness listener is IPv4-only and `ab` does not fall back from `::1`; APR and Apache remain IPv6-enabled.
- Updated the Apache-Test runner to apply every compatibility patch listed in `tests/httpd-tests/patches/series` in order, with a strict applicability check before each patch.
- Put time limits on the sanitizer and Apache-Test commands, and made a stalled `httpd -k stop` report a specific failure instead of hanging the CI runner.

### Runtime and packaging fixes

- Preserved existing file modes when `htdigest` and `htpasswd` replace credential files, and kept temporary-file permission changes attached to the open file descriptor.
- Corrected request-pool lifetimes for negotiation validators and type-map filenames; hardened core output, proxy, CGI/CGID, DAV, and filter error paths so failed reads or incomplete writes do not continue with invalid data.
- Checked cache age parsing and time arithmetic, priority-queue membership, disk-cache header initialization, redirect status parsing, autoindex width limits, and quoted imagemap input.
- Made status output read scoreboard fields through snapshots without changing the shared scoreboard layout, and guarded SSL verification, session-cache deletion, cache-status reporting, and key-cache replacement paths.
- Formatted `mod_status` local timestamps through APR with numeric timezone offsets, avoiding concurrent libc `strftime()` timezone access from worker threads.
- Hardened APR pool allocation failures in proxy connections and listener worker startup, and added coverage for file modes, content negotiation, scoreboard status, balancer-manager, and large transformed proxy responses.
- Added a retained-artifact option and OpenSSL CLI selection to the shared-DSO TLS diagnostic script. These controls improve diagnosis; they do not represent a completed DSO or Valgrind run.
- Tightened legacy package build checks for stamp consistency and unique package selection, fixed changelog generation without shell interpolation, made patch-application lint ignore comments, and verified the Apache-Test sanitizer status before release artifact selection.

## 2026-12-16

### TLS, MPM, and request-processing fixes

- Fixed defects in `mod_ssl`, the caches, DAV, authorization, proxy and LDAP parsing, CGI/CGID cleanup, filters, scoreboard and MPM state, TLS cache handling, support utilities, and request metadata.
- Preserved a pending prefork shutdown signal when a graceful restart re-enters the MPM run loop, so a concurrent `SIGTERM` is not cleared during configuration rebuild.
- Removed the SSI include subrequest pool join that conflicted with subrequest cleanup. SSI teardown copies the shared subprocess environment table back to the base request before destroying the subrequest pool.
- The bounded DAV time formatter now uses the shared `DAV_TIMEBUF_SIZE` definition from `mod_dav.h`; no duplicate local definition remains.
- Preserved the existing `ab -n 1000000` interrupt smoke test while validating `-n` against the counter type and limiting `-c` to `MAX_CONCURRENCY`.
- Moved the ASN.1 key and certificate cache entries and key bytes to the server process pool. This keeps encrypted-key reuse valid across graceful restarts without a cleanup callback in an unloadable `mod_ssl` DSO; replacement and removal still cleanse secret bytes.
- Added a regression test that loads `mod_ssl` as a DSO during configuration testing and checks module shutdown.
- Removed the completed gzip input filter after validating its member, preventing a subsequent core-filter EOS from being misread as a truncated gzip stream.
- Added the optional Apache-Test harness, pinned to `e271a7b5beabc6810d8b8173540c1318e11bb02b`, for execution against selected sanitizer and profiling builds.
- Fixed a mismatched APR table callback type reported by UBSan, isolated the request-time cache per worker thread, and made scoreboard status accesses atomic for threaded MPMs without changing the shared layout.

- Fixed the event MPM timeout mutex deadlock, RewriteLog argument shifting, RewriteMap cache bounds, MIME magic and autoindex parser bounds, and `ab` CSV percentile and median calculations.
- Checked proxy request-body and temporary-file operations, CGI error draining, LDAP error-string lifetimes, empty proxy aliases, DBM fetched-value cleanup, and short-lived DAV/negotiation subrequests.
- Checked integer configuration and expiry parsing, speculative request folding, core output buckets, cache queue removal, FTP multiline replies, SSL helper cleanup, `htcacheclean` daemon paths and dry-run behavior, proxy CIDR and SCGI/AJP bounds, LDAP cache attribute counts, provider-aware cache metadata synchronization, DBM iterators, and external-filter error propagation.
- Fixed `ab` TLS polling, SSL proxy key validation, suEXEC argument handling, `rlimit` parsing, semaphore setup, event/worker shutdown, scoreboard bounds, CGI cleanup PID checks, SSL key/passphrase cleanup, authorization NULL handling, ProxyBlock resolution, CRL diagnostics, and RewriteCookie attributes.
- Preserved cached memory-cache headers when replacement fails; bounded DAV date/buffer operations; checked CGI bucket reads and cgid IPC failures; validated LDAP, MPM, `ab`, and AJP numeric inputs; protected cache expiry arithmetic, memory-cache descriptors/refcounts, SHMCB counters, and proxy balancer weights.
- Corrected event MPM timeout ordering and duplicate descriptor replacement, Digest response-state validation, and CGI stderr cleanup on early redirects.
- Preserved Digest shared-state ownership across module reloads and graceful restarts, retained global mutex handles for the balancer and forensic logger, and matched cached TLS keys to their algorithm and source path.
- Ran cron-mode `htcacheclean` as the configured Apache user by default while preserving an explicit `-u`; added the same packaging change for Wheezy and Precise.
- Hardened disk and memory cache error paths, DAV lock-record handling, proxy body accounting, CGI pipe cleanup, worker transaction-pool allocation, SSL session-cache reporting, and final decompression-limit accounting.
- Rejected empty location and `ServerPath` values, guarded request-walk and scoreboard fallbacks, and validated substitute and external-filter edge cases.
- Tightened malformed AJP response assertions, made release fallback downloads replace package sets only after checksum validation, reported APT rollback failures, and added a timeout to the Precise HTTP smoke test.
- Extended package runtime checks to load shared Digest, balancer, and forensic modules with an active shared TLS session cache.
- Updated the VEX links for the Precise APR-util adapter of CVE-2025-49506.

### Documentation

- Expanded `docs/why-legacy-matters.md` with legacy `mod_php` and dynamic `.htaccess` dependencies, CGI/native hardware integrations, OS-only migration risks, and TLS client-certificate constraints.

## 2026-12-15

### TLS and CVE backports

- Backported the Apache regex and URI fixes for CVE-2017-15715, CVE-2019-10098, CVE-2020-1927, and CVE-2021-30641; recorded the fixes in the VEX data.
- Bounded and reused relative CRL distribution point names during OpenSSL verification (CVE-2026-121482).
- Recorded the packaged OpenSSL applicability of CVE-2026-123780, CVE-2026-120666, CVE-2026-124709, and CVE-2026-95690.
- Backported CVE-2026-107493 to preserve the caller-owned PEM stack on a failed append in OpenSSL 1.1.1zh.
- Backported CVE-2026-43951 to refresh the Content-Language array after it grows.
- Backported the FTP fixes CVE-2026-44186, CVE-2026-29170, and CVE-2026-63045, and protected DAV state files under CVE-2026-42535 and CVE-2026-58415.

### Request handling, MPM, and utilities

- Fixed `ab` HTTPS startup writes by initializing the first write length before `SSL_write()`; sanitizer checks now assert completed and failed HTTPS request counts.
- Guarded every `mod_rewrite` expansion call affected by the recursion/output limits and return HTTP 500 when expansion cannot be completed.
- Rejected NULL strings and short AJP responses, and propagated failed message-type reads.
- Initialize scoreboard process generation in the MPM parent before forking, retaining a guarded thread-zero fallback for other MPMs.
- Use short-lived/request pools for SSL DBM operations, validate session identifiers, check DBM fetch errors, and free fetched datums during expiry/status scans.
- Make `verify_release_signature()` fail closed on invalid InRelease or detached Release signatures; only a missing/unavailable InRelease triggers the detached-signature fallback.
- Folded the follow-up fixes into their existing subsystem patches: fixed additional `ab` TLS/parser and allocation failures, SSL object cleanup, `INFLATE` initialization, cache lock removal, and Digest/LDAP secret handling.
- Added event MPM timeout rollback and child tracking fixes, checked scoreboard/process allocation and unregister paths, and made prefork child shutdown signal-safe.
- Checked signal handling, interval/depth validation, and error cleanup in `htcacheclean` and `htdbm`; validated `suexec` paths and formatting.
- Fixed APT snapshot rollback, malformed `.deb` archive sizes, and UTF-8 preservation in the TOML fallback; expanded the release download and source-bundle checks.
- Corrected additional SSL, DAV, cache, LDAP, and request-parser boundary cases.
- Applied packaging patches with zero fuzz, aligned sanitizer action pins, corrected CVE-matrix links/counts, and taught the VEX linter to validate patch links and the htcacheclean init patch.
- Extended sanitizer regressions with malformed AJP NULL-string/empty frames, bounded rewrite expansion failure, and HTTPS session-cache checks after graceful restart.
- Drain oversized `RewriteMap prg:` replies under `RewriteLock` to keep inherited worker pipes synchronized; test a valid map lookup after an oversized reply.
- Destroy rejected `mod_negotiation` subrequests and clean up/check `mod_mime_magic` decompression failures and read errors.
- Check listener allocation in worker/event MPMs and handle worker pollset creation and listener registration failures by exiting the child cleanly.
- Reject malformed or overflowing Digest `opaque` values, guard missing Digest request state and RFC 2069 response fields, avoid storing NULL usertrack cookie captures, and serialize DBD reslist retries after initialization failure.
- Parse `SSLVerifyDepth` as a bounded integer; reject malformed and overflowing values.
- Handle `ab` SIGINT through a flag checked outside the signal handler, free TLS state after asynchronous connect failure, reject invalid no-file `htdbm` modes, retry interrupted `rotatelogs` writes, and reject an empty `suexec` command.
- Corrected regressions in `htcacheclean` pool cleanup and `DeflateFilterNote Ratio`; failed `Header edit` processing now returns a request error or drops the incomplete output body.
- Corrected proxy FTP address handling and error messages; propagated failed proxy bucket reads, bounded core CRLF lookahead, and returned errors when `mod_filter` regex evaluation fails.
- Validate SSL certificate-chain indices and BIO results, release decoded OpenSSL certificate extensions and BIGNUM data, check SHMCB lock/bounds paths and DBM iteration status, and protect cached LDAP results from eviction races.
- Guard memory-cache references and completion reads, reject malformed disk-cache headers, and bound spelling and MIME-magic parsing; reject absent SSL verification certificates safely.
- Preserve trusted CGI handler dispatch for SSI `#exec` subrequests after the content-type hardening change. Bound and strictly parse HTTP CONNECT requests and responses, including short writes and malformed status lines.
- Guard scoreboard accessors against absent images and one-past-end process/balancer indices; avoid copying from missing worker slots. Correct the PCRE error formatter's output buffer bound.
- Keep proxy balancer worker selection and retry waits outside the global manager mutex, and use independent temporary pools for concurrent SSL DBM cache operations.
- Fixed additional defects in LDAP cache locking, MIME magic bounds, FTP/AJP parsing, cache cleanup, regex error handling, shared-state lifetimes, balancer counters, event MPM cleanup, TLS session caches, credential clearing, DAV arithmetic, core escaping, proxy framing, and command-line utilities.
- Fixed memory-cache reindex and hash-chain cleanup failures, FTP socket error cleanup, SSL ASN.1/BIO error handling, and prefork child signal installation.
- Extended the short sanitizer suite across all four MPMs, including RewriteMap PRG regressions. ITK runs general requests as `nobody` and directs only PRG, rnd, Digest, and balancer probes to a same-user `www-data` loopback vhost; daemon-mode `htcacheclean` runs in prefork sanitizer jobs, while its foreground depth check runs across the matrix.

### Caches, authentication, and regression coverage

- Reject `X-Forwarded-Host` tokens containing whitespace or quotes before virtual-host selection, and reject oversized deflate buckets instead of truncating `uInt` lengths.
- Corrected VEX path-to-component validation for `mod_rpaf` and APR-util, and synchronized the documented patch count.
- Fix `HttpProtocolOptions Unsafe` parsing so a one-character header name is accepted while an empty name remains a 400 error.
- Check the configured core dump directory and `chdir()` result in the fatal signal path without adding unchecked calls to the handler.
- Fail closed with HTTP 500 when `ProxyPassMatch` regex evaluation fails, including the `nocanon` URI check.
- Reject DAV property database keys whose numeric namespace identifier would overflow `int`.
- Compare cached LDAP bind passwords across the complete credential length before deciding whether a cached connection or search entry matches.
- Reject disk cache entries when rewinding metadata fails or cached Content-Length is malformed or out of range.
- Restrict fatal signal handling to signal-safe operations while preserving the configured core dump directory; reject `EnableExceptionHook On` because invoking Apache hooks from a fatal handler is unsafe.
- Read shared proxy balancer activity counters atomically in the manager and load-selection paths.
- Update shared proxy balancer busy, read, and transferred counters atomically across workers.
- Replace unchecked `atoi()` conversions in core HTTP, port, timeout, range, and recursion directives with checked decimal parsing.
- Release LDAP URL cache nodes after URL-copy allocation failures and defer prefork listener shutdown work out of the signal handler.
- Corrected core string substitution and byte-range arithmetic, validated scoreboard indexes, closed listener sockets after partial setup failure, and removed the unsynchronized exploded-time cache.
- Refresh the signed APT repository monthly before its 90-day `Valid-Until` expires, using only successful package builds for the publishing SHA.
- Serialize APR allocator index and free-list checks with the allocator mutex after TSan reproduced a race during concurrent Event MPM requests.
- Check forensic log record sizing and return a request error instead of aborting the server if formatting exceeds its buffer.
- Checked imagemap coordinates and polygon bounds; validated `mod_ext_filter` stages, preserved high-rate request timeout precision, and limited SSI include recursion while releasing completed subrequest pools.
- Bound RewriteMap expression scans and program responses; reject pipe read/write failures without reusing desynchronized subprocess streams.
- Validate SHMCB session index offsets and DER lengths before copying from shared memory, and retire malformed entries.
- Validate Prefork numeric settings and numeric identity conversions, preserve method mask layout, and handle method registration and removal failures correctly.
- Prevent overflow while accumulating HTTP request-line and header bytes and growing the parser buffer.
- Check CGID IPC lengths and complete socket I/O, reject overlong Unix socket paths, and close descriptors on errors.
- Serialize forensic records across workers and report log write failures. Preserve unwritten buffered access log data after a failed flush.
- Retry worker selection without changing the configured balancer timeout and generate the manager nonce from APR random bytes.
- Encode LDAP assertion values without truncation, validate search results, and clear owned bind passwords when replaced or discarded.
- Preserve cached TLS credential data on allocation failure, release extension lookup resources, and validate SSL cache and seed numbers.
- Fail closed on regex execution errors in request matching, rewrite rules, proxy sections, SSI conditions, and environment rules. Bound iterative header edits.
- Retire old Digest replay state at capacity and reject retired challenges. Rotate the Digest secret with the replay table at configuration reload and cleanse it before module unload.
- Validate TLS session cache identifiers and cleanse owned session buffers.
- Serialize DBM TLS session-cache expiry checks with the cache mutex so Worker/Event threads cannot race on the shared expiry timestamp.
- Synchronize listener shutdown and connection queue ownership in Worker and Event.
- Added input validation and error cleanup to `ab`, `htdbm`, `htdigest`, `httxt2dbm`, and suEXEC. Updated Digest passwords through atomic replacement.
- Reject invalid/non-regular `ab -p`/`-u` inputs, close files and buffers on errors, and accept empty POST files safely.
- Make disk-cache metadata writes complete before publication, atomically replace complete header metadata, remove failed temporary files, propagate close/rename errors, and check size limits before accumulating body lengths.
- Apply bundled library and rpaf patch series with zero fuzz and refresh the Expat syscall fallback context against the archived source.
- Canonicalized archive proxy paths, passed the APT signing passphrase on stdin, and added a post-install HTTP smoke check.
- Aligned APR-util format checking and stack-protector flags across build profiles.
- Released APR-util OpenSSL cipher contexts on completion and errors, and verified reuse with the driver.
- Reject oversized `httxt2dbm` input rows and report input read errors.
- Validate numeric `IfVersion` components and report regex execution errors during configuration.
- Reject empty Proxy and ProxyMatch patterns after normalizing the optional proxy prefix, and exercise both regex forms in CI.
- Validate DAV database records and property lengths, use exclusive same-directory temporary files for DAV updates, and preserve existing password files if `htpasswd` updates fail.
- Bound `logresolve` DNS cache entries and release evicted entries. Accept the built-in `#-1` Unix identity sentinel while rejecting it in explicit User/Group configuration.
- Extend sanitizer coverage for DAV PUT/PROPPATCH/PROPFIND/DELETE round trips, `htpasswd` atomic replacement and symlink rejection, and `logresolve` localhost resolution.
- Return HTTP 500 when runtime regex evaluation fails in `ProxyRemoteMatch` or Alias/Redirect match lists, instead of treating the error as a non-match and falling through.
- Exercise regex resource-limit errors against protected files and proxy routing in sanitizer CI; verify they return HTTP 500 instead of serving a later match or direct backend response.
- Exercise Digest replay-table saturation at positive and unlimited nonce lifetimes, plus zero-lifetime replay; record pressure timing and reject retired or reused nonces.
- Reject cross-vhost client authentication when the TLS handshake used different CA, CRL, verification-mode or depth settings. Preserve the verification result and cache depth only after a successful quick recheck.
- Reject invalid numeric IDs and out-of-range values in suEXEC, htcacheclean, CGI log directives, AutoIndex sizing and ab proxy ports.
- Validate numeric Apache User and Group IDs before converting to the system types.
- Reject SSLRequire regex errors, cap boolean nesting at 128, and open expression files without blocking on Linux before checking their type.
- Release registered zlib streams only once and preserve streams during retryable input reads.
- Refresh request defaults when mod_rpaf switches virtual hosts and reject empty forwarded host entries.
- Bound HTTP chunk line lengths before adding the current buffer, create FTP PASV sockets for the selected endpoint family, and reject failed htpasswd confirmation reads.
- Pin Actions and source archives, verify the zero-fuzz source replay in CI, and require successful builds and sanitizer checks for the exact publication revision.
- Verify static dependency headers in both legacy builds and apply the shared htcacheclean init patch with zero fuzz.
- Checked SSLRequire compilation and evaluation, TLS client verification and BIO ownership, Substitute filtering, Digest replay tracking, forwarded metadata, CONNECT tunneling, and cache ownership.
- Refresh the OpenSSL 1.1.1zh patch context against the archived source so the series applies with zero fuzz.
- Verify archived package inputs on the build runner and publish the exact patched Apache source archive in GitHub Releases.
- Consolidated the Apache patch series into subsystem patches and placed the TLS and AJP CVE backports in dedicated patch files.
- Bound Substitute expansion across each output line, harden TLS expression file reads, and close CONNECT tunnels cleanly after raw socket I/O.
- Validate the original proxy peer against the destination virtual host before applying forwarded client metadata.
- Tighten APR-util number parsing and erase password comparison buffers after use. On Linux, wait for the kernel CSPRNG to initialize before generating APR random bytes.
- Verify ABI headers from the freshly built packages and include `libapr1` in the APT portal's installation commands.
- Reject malformed integer values in `mod_filter` providers and `ProxyRemote` ports; validate `CacheLastModifiedFactor` completely and clamp its computed age before integer conversion; parse RFC 1413 response ports strictly; and reject malformed `RewriteRule` cookie expiry intervals.
- Destroy DAV destination lookup subrequests after formatting early error responses, preserving their diagnostic text until response generation finishes.
- Clamp oversized response `Cache-Control: max-age` values before seconds-to-microseconds conversion to avoid signed overflow on untrusted cache metadata.
- Preserve valid `ProxyRemoteMatch` URL paths after strict port parsing.
- Update balancer busy counts atomically without the cross-process manager lock, count requests only after backend URL rewriting succeeds, and prevent counter underflow during late post-request cleanup.

## 2026-12-14

### APR, CGI, and utility fixes

- Corrected `htpasswd`'s check for `apr_md5_encode()`: `APR_SUCCESS` is zero, so the old inverted test rejected every successful MD5 password encoding.
- Included `<stddef.h>` in APR's general header so GCC/Clang use standard `offsetof` instead of null-pointer subtraction in `APR_OFFSETOF`; this avoids undefined behavior in Apache configuration offsets and APR ring sentinels.
- Cast APR table-index flag shifts to `apr_uint32_t`, avoiding signed-shift UB at hash index 31.
- Skip APR-util brigade `memcpy` for empty buckets so a legal `NULL` source is never passed to the nonnull `memcpy` interface.
- Restrict worker scoreboard process-generation initialization to thread slot 0, preventing concurrent writes from worker threads detected by TSan.
- Bound `mod_cgid` script PID hash keys to the lifetime of each CGI process, releasing per-entry storage after the parent consumes the child PID.

### Module and sanitizer integration

- Included APR character helpers explicitly in `mod_rpaf`; without `apr_lib.h`, `apr_isspace()` became an unresolved runtime symbol in the DSO. The sanitizer job builds that DSO with the matching `apxs`. The live suite uses `mod_cgid` for worker/event and repeats CGI requests to cover daemon cleanup.
- Set APR's detected `struct rlimit` capability and link sanitizer builds to their matching static Expat archives. Build the test-only `mod_rpaf.so` as a PIC DSO while keeping APR, APR-util, and Expat static.

## 2026-12-12

### TLS, DAV, proxy, filters, and authentication

- Fixed CVE-2026-29169: `mod_dav_lock` indirect-lock NULL pointer dereference in `dav_generic_refresh_locks()` (`dp_scan` vs `dp`, backport of upstream `r1933354`).
- Fixed CVE-2026-59797 by disallowing `file()` expression function inside `.htaccess` `SSLRequire` context in `mod_ssl` (`ssl_expr_has_file_func()`).
- `mod_ssl` (`ssl_engine_kernel.c`): enforced per-vhost CA mismatch checks on fresh non-resumed keep-alive connections without `renegotiate`.
- `mod_substitute.c`: cleaned `ctx->linebb`/`ctx->pattbb`/`ctx->passbb` and reset `ctx->line_len` on all error paths before `apr_pool_clear(ctx->tpool)`, enforced `AP_SUBST_MAX_LINE_LEN` on single-bucket lines and quick/non-flatten paths, and tracked `s1_len` in `SEDSCAT`.
- `mod_authnz_ldap.c`, `mod_proxy_balancer.c`, `mod_proxy_connect.c`, `mod_autoindex.c`, `htcacheclean.c`, `rotatelogs.c`, `event.c`/`worker.c`: removed dead `sent_user == NULL` check, failed closed on `PROXY_THREAD_LOCK`, marked partially-sent CONNECT responses `aborted`/`AP_CONN_CLOSE`, replaced `atoi()` with `apr_strtoi64()`, checked `max <= 0` in `htcacheclean`, checked `apr_time_exp_gmt()`/`apr_snprintf()` in `rotatelogs`, and switched `dying`/`workers_may_exit`/`listener_may_exit` to `apr_atomic_cas32`/`xchg32`.
- Fixed subrequest early-return, re-evaluated `cfg->enable` after `ap_update_vhost_from_headers()`, and prevented `X-Forwarded-Proto: http` from falling through to `X-Forwarded-HTTPS`/`X-HTTPS`.
- Fixed CVE-2017-12613 by removing invalid `return APR_EBADDATE;` in `void SystemTimeToAprExpTime()`.
- Backported `CVE-2017-12618` to the older APR-util source branch.
- Updated the security records (`CVE-2026-28780` High, added `CVE-2017-12618`, `CVE-2026-29169`, `CVE-2026-59797`, `CVE-2026-34032`, `CVE-2026-33857`, `CVE-2026-34059`), `README.md`, and `scripts/test_sanitizers.py` (cross-vhost mTLS and repeated `mod_substitute` `APR_ENOSPC` tests).

### APR fixes and CVE backports

- Added an APR `getrandom` fallback that uses `GRND_NONBLOCK` (`0x0001`), reset `errno = 0`, and fell back to `DEV_RANDOM` on `ENOSYS`/`EPERM`/`EACCES`/`EAGAIN`.
- Fixed CVE-2026-34502 in APR-util: cleaned `conn->tb` on error in `get_server_line()`, added `errno`/`INT64_MAX/APR_USEC_PER_SEC` check in `stat_read_time()`, and replaced `apr_atoi64()` with `strtoull()` in `stat_read_uint64()`.
- Fixed CVE-2025-49506 by zero-initializing `sample` and adding a `__GNUC__` `always_inline` branch.
- Preserved the `libapr-1.so.0` ABI and enabled Full RELRO, stack protection, and `_FORTIFY_SOURCE=2`.
- Backported `CVE-2023-49582` — `0600` permissions on Unix named shared memory segments in `shmem/unix/shm.c`.
- Backported `CVE-2017-12613` to the older APR source branch.
- Added the APR fallback (`SYS_getrandom` `318`/`355` with `ENOSYS` fallback to `/dev/urandom` in `misc/unix/rand.c`).
- Added `apr` CVEs (`CVE-2023-49582`, `CVE-2017-12613`, `CVE-2022-24963`, `CVE-2022-28331`) to `security.csv` and `scripts/lint_vex.py`.

### Proxy protocols and command-line utilities

- Backported five CVEs (`CVE-2026-56153`, `CVE-2026-56154`, `CVE-2026-42356`, `CVE-2026-42528`, `CVE-2026-121991`):
  - `mod_proxy_scgi.c`: fixed signedness OOB read (`long readlen` instead of `apr_size_t` with `ap_get_client_block()` `-1`).
  - `server/protocol.c` & `mod_proxy_ajp.c`: moved strict `HTTP/1.0 Transfer-Encoding`, non-`chunked` `TE`, and `Content-Length` syntax/duplicate validation into `ap_read_request()` and pre-header `mod_proxy_ajp`.
  - `mod_proxy_connect.c`: fixed `POLLHUP`/`POLLERR` busy-loop (`rv = APR_EOF`), replaced `-1` infinite poll timeout with configured timeout, moved `AllowCONNECT` check before DNS lookup, and checked `apr_snprintf`/`apr_socket_send` errors.
  - `mod_substitute.c`: checked `apr_brigade_pflatten`/`apr_bucket_read`/`do_pattmatch` return values and added 1 MiB line/expansion limits.
  - `mod_ssl`: excluded `TLSv1.3` from default `SSL_PROTOCOL_ALL` (opt-in `+TLSv1.3` while keeping per-directory `SSLVerifyClient` compatible), added `SSL_CTX_new()` `NULL` check, restored OpenSSL 1.1.0+ native auto-ECDH, and cleaned up nested `#if` blocks.
  - `mod_disk_cache.c` & `mod_proxy_balancer.c`: checked `apr_file_read_full`/`apr_file_close`; synchronized SHM worker updates with `PROXY_THREAD_LOCK`, `apr_cpystrn`, and `apr_strtoi64`.
  - `support/htpasswd.c`, `htdbm.c`, `ab.c`, `suexec.c`: fixed `mkrecord` off-by-one, removed `rand()` fallback in `ALG_CRYPT`/`htdbm`, added `secure_zero`, fixed `ab -f TLS1*` version pinning, and replaced `atoi` with `strtoul` in `suexec`.
- Preserved and restored `c->remote_host` and `c->double_reverse` across keep-alive requests.
- Replaced `atoi()` in `stat_read_uint32` / `stat_read_time` with range-checked `apr_strtoi64()`.
- Fixed `htcacheclean -u` option parsing.
- Corrected the CVE-2026-33006 and CVE-2024-43204 records, added the VEX linter, and documented APT pinning and dynamic system dependencies.

### Bundled libraries and module compatibility

- `zlib 1.3.2` -> `zlib 1.4` (`-std=gnu99`, `contrib/` excluded; closes `CVE-2026-85091`, `THM-ZLIB-001`, `TOB-ZLIB-*`, scanner hygiene for `CVE-2026-4738`).
- `expat 2.11.0`: added 4 upstream post-release PRs  (`CVE-2026-141595`, `CVE-2026-137992`, `CVE-2026-139881`, `CVE-2026-141596`) and a kernel `getrandom` fallback (`SYS_getrandom` `318`/`355` fallback so Expat uses `getrandom(GRND_NONBLOCK)` on backported `3.17+`/`5.15`/`6.8`/`7.0` kernels and gracefully falls back to `/dev/urandom` on `ENOSYS` on `3.2` kernels).
- Updated OpenSSL from `1.1.1w` to `1.1.1zh`, configured with `no-shared no-dso no-dtls no-dtls1 no-dtls1_2 no-cms no-sm2 no-sm3 no-sm4 no-srp no-psk no-comp`, plus 4 manual backports from OpenSSL `3.5.9`/`3.5.10` (`patches/openssl/`: `CVE-2026-35189`, `CVE-2026-54872`, `CVE-2026-75806`, `CVE-2026-107496`).
- Bounded `pcre_exec()` in `server/util_pcre.c` (`ap_regexec()`) with stack-local `pcre_extra` (`match_limit = 250000`, `match_limit_recursion = 2000`) without altering `struct ap_regex_t` ABI.
- Backported `htcacheclean -u <user>` and root refusal from a newer Apache release, and updated `/etc/init.d/apache2` `start_htcacheclean` to pass `-u"${HTCACHECLEAN_USER:-www-data}"`.
- Backported per-directory `SSLVerifyDepth` enforcement on every request in `mod_ssl` (`ssl_hook_Access()`).
- The existing `mpm-itk` patch includes the `CVE-2011-1176` fix and checks `setgid`, `initgroups`, and `setuid` return values.
- Integrated `gnif/mod_rpaf 0.8.4` with `0.6` directive aliases (`RPAFenable`, `RPAFsethostname`, `RPAFproxy_ips`, `RPAFheader`), `r->headers_in` `apr_pstrdup` fix, keep-alive `rpaf_https` / IPv6 `apr_sockaddr_t` cleanup fixes, thread-safe `worker`/`event` MPM handling, Full RELRO, and `<IfModule rpaf_module>` in `rpaf.conf`.
- Added machine-readable vulnerability records and a security portal.

## 2026-12-11

### Proxy, DAV, filters, and TLS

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

### Concurrency and compiler fixes

- `modules/metadata/mod_unique_id.c`: replaced non-atomic `cur_unique_id.counter` read-modify-write in `gen_unique_id()` with `apr_atomic_inc32(&unique_id_counter)` (fixed live TSan data race under `worker` MPM).
- `server/util_pcre.c`: removed `((ap_regex_t *)preg)->re_erroffset = (apr_size_t)(-1)` mutation in `ap_regexec()` on shared compiled regexes (fixed live TSan data race under `worker` MPM).
- `modules/ssl/ssl_engine_config.c`: replaced `atoi()` + `< 0` on unsigned `apr_size_t` in `ssl_cmd_SSLRenegBufferSize()` with strict `apr_strtoi64()` bounds validation.
- `include/http_core.h`, `server/core.c`: changed `content_md5 : 2` bitfield from `signed` to `unsigned` (preventing `2` from truncating to `-2`) and clarified `strcmp(cmd->path, "/") != 0`.
- `modules/generators/mod_status.c`: fixed `proc_tcs = proc_tcs;` self-assignment typo to `proc_tcs = tmp_tcs;`.
- `modules/metadata/mod_headers.c`: replaced `tag->arg = '\0';` with `NULL`.
- `modules/cache/cache_util.c`: sized `enc_table[65]` so the NUL terminator is not truncated.
- `modules/cache/mod_mem_cache.c`: protected `obj->complete = 1;` writes in `store_body()` with `sconf->lock` to match `open_entity()` (fixed live TSan data race under `event` MPM).

### Protocols, TLS, and authentication

- AJP (`ajp_msg.c`, `ajp_header.c`): strict `msg->len` / NUL-terminator bounds in `ajp_msg_get_*` and return `rc` instead of `NULL` `r->headers_out` in `ajp_unmarshal_response()`.
- Proxy (`proxy_util.c`, `mod_proxy_ftp.c`): `%00` truncation / slice-bounds / `(unsigned char)` fixes in `ap_proxy_canonenc()`, per-request `r->pool` `forward_info` with scrubbed `proxy_auth` in `ap_proxy_determine_connection()`, and `n > 0` underflow guard in `proxy_send_dir_filter()`.
- SSL/TLS (`ssl_expr_scan.l/.c`, `ssl_util_ssl.c`, `ssl_engine_io.c`, `ssl_engine_rand.c`, `ssl_engine_init.c`): `caStr` bounds check in `yylex()`, embedded `\0` rejection in `SSL_X509_getCN()`, `X509_check_host()` SAN/wildcard support for `SSLProxyCheckPeerCN`, `readbytes < 0` + 64-bit comparison in `ssl_io_filter_input()`, `RAND_poll()` replacing uninitialized `stackdata`, and `ssl_log_ssl_error()` replacing `ERR_print_errors_fp(stderr)`.
- Auth/LDAP (`mod_authnz_ldap.c`, `util_ldap.c`, `mod_authn_file.c`, `mod_auth_digest.c`): `reqs_arr` `NULL` check, blank `r->user` / `sent_user` guards, `sec->groupattr` lock scope, `volatile` password/line scrubbing, `opaque_lock` around `*otn_counter`, `digest_consttime_equals` before `nonce_time` decode, and strict `*endptr == '\0'` on `nc`.
- Core/Filters/Cache/Support (`mod_substitute.c`, `cache_cache.c`, `server/util.c`, `http_filters.c`, `unixd.c`, `mod_cern_meta.c`, `util_script.c`, `util_pcre.c`, `mod_dumpio.c`, `mod_usertrack.c`, `htpasswd.c`): zero-length regex loop + `ap_pregsub` `NULL` guards, empty-cache eviction `NULL` guard, exact `ap_find_token()` length match, strict `TE` + `apr_isdigit(*lenp)` `CL` validation, `apr_strtoi64` UID parsing, `len > 0` trailing-space trimming, `ap_regexec` `INT_MAX` bounds, `mod_dumpio` `malloc` `NULL` + `ap_escape_logitem()`, and `apr_generate_random_bytes()` in `htpasswd`/`mod_usertrack`.

### Digest shared-memory tracking

- Enabled shared-memory client/nonce-count tracking in `modules/aaa/mod_auth_digest.c`. The implementation:
  - Removed `#undef APR_HAS_SHARED_MEMORY` / `#define APR_HAS_SHARED_MEMORY 0` and wired `apr_rmm_init()`, `apr_rmm_destroy()`, `apr_rmm_addr_get()`, and `apr_rmm_offset_get()` for `client_list`, `opaque_cntr`, `otn_counter`, `add_client()`, and `gc()`.
  - Replaced `tmpnam()` with anonymous `apr_shm_create(..., NULL, ctx)` and `apr_global_mutex_create(..., NULL, APR_LOCK_DEFAULT, ctx)` + `unixd_set_global_mutex_perms()`.

### Cache bounds and credential handling

- `modules/cache/mod_mem_cache.c`: added `APR_SIZE_MAX / 1024` overflow check in `set_max_cache_size()` and `val == 0 || val > INT_MAX` bounds check in `set_max_object_count()`.
- `modules/cache/cache_cache.c` (`cache_init`): added `NULL` checks for `malloc(sizeof(cache_cache_t))`, `cache_hash_make()`, and `cache_pq_init()` with proper cleanup on failure.
- `modules/proxy/mod_proxy_balancer.c`: replaced raw `isspace()` with `apr_isspace()` on `char` values in `set_balancer_param()`.
- `modules/proxy/mod_proxy.c`: replaced unchecked `strtol(str, NULL, 10)` in `set_proxy_timeout()` with strict `errno`/`end`/OWS/non-negative validation.
- `modules/aaa/mod_auth_basic.c`: added `auth_basic_secure_bzero()` (`volatile unsigned char *`) to scrub the decoded Basic password from `r->pool` immediately after `check_password()`.
- `modules/ssl/ssl_util.c` (`ssl_asn1_table_set`, `ssl_asn1_table_unset`): added `length <= 0` and `malloc()` `NULL` checks, and `OPENSSL_cleanse()` before `free(asn1->cpData)`.

### Memory safety and cryptographic cleanup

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

### Proxy and Digest authentication fixes

- Backported `CVE-2024-38477` (`mod_proxy`: NULL `uri->hostname` check in `ap_proxy_determine_connection()` and `ap_proxy_http_request()`).
- Backported `CVE-2026-48005`, `CVE-2026-73636`, `CVE-2026-73637` (`mod_auth_digest`: per-nonce `last_nonce_time`/`nonce_count` tracking via `client_update_nonce()` only after full verification, `client_lock` scope fixes, `opaque_lock` unlock fix in `gen_client()`, `gc()` empty-bucket guard, 503 on client allocation failure, and 401/407 `Authentication-Info` guard) while keeping Apache 2.2 `AuthDigestQop` and `AuthDigestNonceFormat` directives intact.

### Static dependencies and compatibility fixes

- Statically linked `expat 2.11.0` (`-DXML_DEV_URANDOM`) and `openssl 1.1.1w` (`no-shared no-dso`).
- Backported CVE-2022-25147, CVE-2025-49506, CVE-2026-32327, and CVE-2026-34502, with support for OpenSSL 1.1.1.
- Enabled Full RELRO.

- Statically linked `pcre 8.45`, `zlib 1.3.2`, and `openssl 1.1.1w` with `-fvisibility=hidden`, `--exclude-libs`, SSP, `_FORTIFY_SOURCE=2`, and Full RELRO (`-Wl,-z,now`).
- Kept `MODULE_MAGIC_NUMBER_MAJOR = 20051115` and `struct request_rec` layout unchanged (`CVE-2024-38476` trust flag stored in `r->notes`).
- Fixed `mod_ssl.so` runtime symbol resolution against OpenSSL 1.1.1w (`HAVE_SSL_RAND_EGD` guarded by `#ifndef OPENSSL_NO_EGD`; `ssl_util_thread_setup` guarded by `OPENSSL_VERSION_NUMBER < 0x10100000L`).
- Added `fix-warnings-openssl-1.1.1.patch`, `fix-warnings-core-and-mpm.patch`, and `fix-warnings-modules.patch`, bringing C compiler warnings down from 46 to 0 across all four MPMs and modules.

## 2026-12-10

### Public release

- Published the project in the public GitHub repository, making the Apache 2.2 backport work, source changes, and maintenance documentation available for public review.
