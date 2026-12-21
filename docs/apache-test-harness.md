# Apache-Test regression harness

## Purpose

The project keeps focused regression and security tests in `scripts/test_sanitizers.py`. The required Apache-Test run adds a larger, historically maintained set of HTTP, HTTPS, proxy, filter, authentication, and security scenarios that drive the built Apache server through real requests. We use this suite as an execution harness for the instrumented binary as well as a functional regression suite.

The main objective is not merely to obtain a green TAP summary. Requests must execute code in the server so ASan, UBSan, TSan, and Valgrind can detect invalid memory access, undefined behavior, races, and leaks while those paths run. This matters for the security-hardening changes: a patch can compile cleanly while its changed path still has a runtime defect. Apache-Test gives us a broad, already established set of protocol and module scenarios to exercise those paths alongside the project's focused tests.

Apache-Test does not prove complete source or branch coverage, and the suite does not touch every hardening change on every run. It is an additional source of realistic execution and regression checks, not a replacement for focused tests, source review, package verification, or targeted tests for a particular patch. Both parts of the result matter: TAP failures need investigation as functional failures or test incompatibilities, and sanitizer diagnostics fail the job independently of the TAP summary. Tests are skipped only when their required module, feature, or protocol is unavailable in the tested Apache 2.2.22 configuration.

## Pinned inputs

| Input | Pin | Reason |
| --- | --- | --- |
| `apache/httpd-tests` | `e271a7b5beabc6810d8b8173540c1318e11bb02b` (2019-05-07) | A fixed historical snapshot, dated after Apache 2.2.34, that retains broad HTTP and TLS coverage while its test modules and configuration can be brought up on Apache 2.2 with a small, explicit compatibility patch. |
| `Apache-Test` | `1.43` | The harness version used for the successful local run. |

The chosen snapshot is not presented as an official Apache 2.2 branch or as the latest upstream test revision. We compared later test-suite revisions and stopped at a revision that has a broad, useful regression set while avoiding a wholesale port of the test harness to Apache 2.4 APIs. One concrete compatibility boundary is upstream commit [`95f9d450`](https://github.com/apache/httpd-tests/commit/95f9d4507d9246e4e7ec5ded6712cfcfc584ed65), dated 2021-09-18: it changes a C test module to use `APLOG_TRACE2`, which Apache 2.2 does not provide. Later test configurations also assume Apache 2.4 directives. The 2019-05-07 snapshot retains the mature HTTP and TLS tests, including the TLS 1.3 handling added in that commit, while needing only a narrow, explicit compatibility patch. The exact commit is checked out by GitHub Actions; the SHA fixes the test inputs over time. `tests/httpd-tests/patches/series` adapts test assumptions for Apache 2.2; it does not change Apache server code.

The snapshot choice was also checked in practice against the rebuilt Wheezy package: the complete local run completed 134 test files and 7,556 checks successfully. This confirms that the selected test framework and baseline configuration can run end to end on the target server. It does not imply that every later upstream test is incompatible or that every individual assertion maps directly to a project patch.

The compatibility changes include using `ab` without its unsupported `-B` option, targeting the IPv4 loopback address in its smoke test because ApacheBench does not fall back from `::1` when the test listener is IPv4-only, sending chunked requests as HTTP/1.1, matching the project's strict malformed-request responses, skipping assertions for unavailable request-trailer APIs and 2.4-only `SetEnvIfExpr`, and preserving the project's fixed Apache module ABI minor. The `mod_deflate` gzip regression is fixed in Apache source and covered by the suite's `t/modules/deflate.t`.

Apache-Test's certificate generator must use the OpenSSL CLI built with the Apache under test. The test job runs on Ubuntu 26.04, whose system OpenSSL may write RSA keys in a newer PEM format than the Apache 2.2 proxy-certificate loader accepts. The sanitizer and profiler jobs therefore set `APACHE_TEST_OPENSSL_CMD` to the matching static OpenSSL 1.1.1zh binary; the full-stack job uses its instrumented 1.1.1zh binary. The helper records the selected CLI and its version in `openssl.log` so artifacts show which implementation generated the test certificates.

## Local result

On 2026-12-16, the complete pinned suite ran against the rebuilt Wheezy package with no sanitizer instrumentation:

- 134 test files and 7,556 checks;
- all executed tests passed;
- runtime: about 305 seconds;
- the run used the installed Apache 2.2.22 package and its TLS modules.

The complete console log was retained in the local work area as `/tmp/e271-full-clean-tree.log` on the build VM. The run is a functional regression result; sanitizer and profiler results must be recorded separately for each instrumented run.

## Expected skips and scope limits

The following groups are expected to skip on this build. A skip is reported by the harness and is not counted as a pass for that feature.

- **Apache 2.4 or later APIs/features:** expression sections, `mod_authz_core`, `SetEnvIfExpr`, `MergeSlashes`, `remoteip`, session modules, `mod_ratelimit`, newer strict-protocol cases, and CVE-2019-0215.
- **Modules not built in the tested configuration:** HTTP/2, Brotli, Lua, FCGI proxy, reflector/data/buffer, bucketeer/case filters, echo, and several PHP tests.
- **Unavailable implementation details:** OCSP support and request-trailer APIs.
- **Platform-specific case:** the NNTP-like deferred-accept test is skipped on Linux.

Other tests may be marked TODO by the historical suite. Keep their output visible; do not convert TODO, skip, or an unexpected failure into a pass by filtering the final summary. Any new failure must be inspected against the test's introduction and the Apache 2.2 behavior before classifying it as a product defect or an inapplicable 2.4 expectation.

## Workflow integration

The pinned Apache-Test suite runs in every selected sanitizer or profiling job in `sanitizer-check.yml`. It runs after the project's focused tests in each selected job, against that job's same Apache binary and MPM. The sanitizer or profiler remains active while Apache-Test sends requests; the helper scans retained output for diagnostics independently of TAP status. It uploads the test output, generated configuration, server logs, OpenSSL CLI version, and profiler files as an artifact.

The Wheezy and Precise package workflows also run the complete pinned suite independently inside each target chroot, after installing the packages built by that workflow. These runs use the installed `/usr/lib/apache2/mpm-prefork/apache2` binary and `/usr/bin/apxs2`, the chroot's legacy Perl and Debian/Ubuntu Perl modules, and no sanitizer or profiler. The workflow mounts the pinned test suite, the checksum-verified Apache-Test 1.43 library, and an artifact directory into the chroot. It retains a separate log artifact for each package target. This checks the binaries and modules that are actually placed in the `.deb` packages; it is distinct from the instrumented source builds.

The package run does not load every available DSO. Apache-Test's generated configuration assumes modules are built into `httpd`; loading every package module also activates unrelated 2.4-era test configuration on Apache 2.2. It loads the package's enabled module set and adds `mod_ssl`, `mod_headers`, and `mod_version` when they are not already built in. Apache-Test's module map is populated from both the static module list and the enabled package `.load` files, so it only skips a module when the package neither builds nor loads it.

For TLS, Apache-Test's `httpd -l` scan lists static modules but does not include DSOs loaded from configuration. In package mode the helper creates a single `mods-enabled/ssl.load` symlink when needed and includes `/etc/apache2/mods-enabled/*.load` in the generated configuration preamble. It also enables `headers.load` and `version.load` when those modules are not static, because the pinned test configuration uses their directives. Enabled package DSOs are loaded before generated `<IfModule>` sections, while test invocations execute the actual installed package binary directly. The matching OpenSSL 1.1.1zh CLI generates the CA and proxy client certificates; the package helper requires `t/conf/ssl/ca/asf/proxy/client_ok.pem` before it can report success.

APR 1.4.6 has legacy `getaddrinfo` configure probes that GCC 14 rejects because their test program calls `exit()` without including `<stdlib.h>`. The Ubuntu sanitizer builds validate IPv6 loopback resolution directly before seeding those probe results, then require `APR_HAVE_IPV6=1` in every sanitizer-matrix APR build. This keeps the IPv6 Host-header cases in `server_name_port.t` running against an IPv6-capable APR.

Apache-Test's auxiliary HTTP and HTTPS listener used by `t/ab/base.t` is IPv4-only. With IPv6 enabled in APR, ApacheBench resolves `localhost` to `::1` and does not retry the IPv4 address if that listener is absent there. The test therefore rewrites only its benchmark target to `127.0.0.1`; it does not disable IPv6 in APR or Apache.

When TAP files fail, the helper cleans the temporary server state and reruns only those files with `-verbose`. The artifact includes the original suite output and the verbose replay so expected and actual responses can be inspected without repeating the full matrix.

This ordering preserves the project's fast, focused checks and then uses Apache-Test to drive additional server code while the selected runtime guard remains active. A clean compilation or a successful focused suite alone cannot reveal failures in code paths they did not execute. Conversely, an Apache-Test run that cannot start the server is an infrastructure or configuration failure, not a successful sanitizer pass; diagnose and fix that before interpreting TAP results.

- Push/PR runs and manual runs without another profile selection execute the sanitizer matrix, including the complete Apache-Test suite on each build.
- With `deep_checks=true`, Apache-Test runs after each selected `-O0`/`-O2` ASan/UBSan job and after the Valgrind job.
- With `massif_profile=true` or `heaptrack_profile=true`, the harness starts Apache through the corresponding profiler wrapper.
- With `fullstack_asan_ubsan=true`, it runs against the fully instrumented Clang dependency stack.

Every sanitizer/profile build runs the same complete pinned Apache-Test suite after the focused tests. The Wheezy and Precise production package runs execute that same suite against the installed package in each target chroot. The sanitizer matrix and the Wheezy and Precise package workflows are manual or reusable workflows; they do not start on ordinary pushes or pull requests. The lint workflow is the automatic push/PR check. Additional optimization, Valgrind, memory-profiling, and full-stack builds are manual selections. Selecting one of those profiles does not reduce or replace Apache-Test. There is no separate Apache-Test opt-in switch.

The manual Heaptrack job installs `libc6-dbg` before profiling so the interpreter can resolve internal glibc and loader frames. It records the installed package versions in the job log. Both the focused suite and Apache-Test artifacts contain a `*.leaks.folded` file next to each profile and text summary. Each folded entry contains a recorded allocation stack and its bytes remaining at the end of the trace, without the text summary's top-N limits. Zero-byte entries may also be present. Heaptrack does not determine pointer reachability, so a positive value alone does not establish a server defect. The reports currently apply no project allowlist or byte threshold; unresolved stacks remain visible for review. Installing debug symbols after a trace has already been interpreted does not restore its missing symbols.

## Reproducing in a Linux build environment

Install the pinned `Apache-Test` version and the Perl dependencies listed in the upstream README, check out the pinned commit, then run:

```sh
git clone https://github.com/apache/httpd-tests.git
git -C httpd-tests checkout --detach e271a7b5beabc6810d8b8173540c1318e11bb02b
while IFS= read -r patch; do
  [ -n "$patch" ] || continue
  git -C httpd-tests apply "$PWD/tests/httpd-tests/patches/$patch"
done < tests/httpd-tests/patches/series
perl httpd-tests/Makefile.PL -apxs /path/to/apache-prefix/bin/apxs
make -C httpd-tests
```

The workflow helper `scripts/run_httpd_tests.sh` performs these checks against the selected build prefix, runs `t/TEST -clean` before the suite, preserves the generated configuration and logs, and fails on sanitizer reports independently of TAP status. Set `APACHE_TEST_OPENSSL_CMD` to the matching OpenSSL 1.1.1zh CLI when running it manually; do not let the system OpenSSL generate the proxy client keys.
