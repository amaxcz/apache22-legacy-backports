# Manual shared-DSO runtime diagnostics

`scripts/test_mod_ssl_runtime.sh` exercises the package build where `mod_ssl` and related modules are loaded as shared objects. It supplements `apache2 -t`: the test starts a live server, sends HTTP and HTTPS requests, performs two graceful restarts, recycles request workers, and checks encrypted RSA and EC key reuse. It also confirms that SSL, Digest, proxy, balancer, and forensic modules are reported as shared and that `mod_ssl.so` remains mapped in the master process across reloads.

The test is intended for the packaged Apache 2.2 configuration in the Wheezy or Precise build environment. It uses temporary certificates and a temporary document root. To generate certificates with the same OpenSSL CLI used for the target stack and retain diagnostic files:

```bash
APACHE_TEST_OPENSSL_CMD=/opt/openssl-static/bin/openssl \
KEEP_WORK=1 bash scripts/test_mod_ssl_runtime.sh \
  /usr/lib/apache2/mpm-prefork/apache2 \
  /usr/lib/apache2/modules/mod_ssl.so \
  /usr/lib/apache2/modules/mod_authz_host.so
```

The helper prints the temporary directory after shutdown. Review `runtime-identity.txt`, `error.log`, `forensic.log`, `access-pids.log`, the module list, and the saved `/proc/<master-pid>/maps` snapshots. Distinct request PIDs demonstrate worker recycling; the master PID and mapped DSO snapshots identify the process and module image across graceful restarts. A failure to start or map the shared module is a failed infrastructure/runtime check, not a sanitizer pass.

## Separate Valgrind investigation

The shared-DSO scenario is not part of the ordinary package verification and is not run under Valgrind automatically. When investigating a crash such as an invalid jump into an unmapped address, use a dedicated diagnostic build with symbols and a Valgrind wrapper for the actual long-lived server process. Keep one log per PID and preserve the generated configuration and `error.log`; do not infer a clean run from the wrapper's initial `-t` or `-M` commands. Run the reload scenario and the profiler as a separately selected manual task, and inspect each server PID's complete Valgrind `ERROR SUMMARY` before drawing conclusions.

Massif and Heaptrack are separate memory-profile runs. Their remaining-at-exit allocations are profile observations, not by themselves proof of unreachable memory. Keep their artifacts independent from the Valgrind run and do not use them as a release pass/fail threshold without a reviewed baseline.

This procedure describes diagnostic coverage; it does not claim that a Valgrind reload run or long memory profile has been executed for every release.
