#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 HTTPD_TESTS_DIR HTTPD_PREFIX ARTIFACT_DIR MODE" >&2
  exit 2
fi

TESTS_DIR=$(cd "$1" && pwd)
PREFIX=$(cd "$2" && pwd)
ARTIFACT_DIR=$3
MODE=$4
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)
EXPECTED_REV=e271a7b5beabc6810d8b8173540c1318e11bb02b
HTTPD="$PREFIX/bin/httpd"
APXS="$PREFIX/bin/apxs"
LOG_DIR="$ARTIFACT_DIR/apache-test"
RUN_LOG="$LOG_DIR/run.log"
OPENSSL_CMD=${APACHE_TEST_OPENSSL_CMD:-openssl}
if [ -n "${APACHE_TEST_PERL5LIB:-}" ]; then
  export PERL5LIB="${APACHE_TEST_PERL5LIB}${PERL5LIB:+:$PERL5LIB}"
fi

mkdir -p "$LOG_DIR"
test -x "$HTTPD" || { echo "Missing httpd binary: $HTTPD" >&2; exit 1; }
test -x "$APXS" || { echo "Missing apxs: $APXS" >&2; exit 1; }
command -v "$OPENSSL_CMD" >/dev/null 2>&1 || {
  echo "Missing Apache-Test OpenSSL CLI: $OPENSSL_CMD" >&2
  exit 1
}
ITK_MPM=0
if "$HTTPD" -V 2>&1 | grep -Eqi 'Server MPM:[[:space:]]*ITK'; then
  ITK_MPM=1
fi
export APACHE_TEST_OPENSSL_CMD="$OPENSSL_CMD"
OPENSSL_VERSION=$("$OPENSSL_CMD" version)
case "$OPENSSL_VERSION" in
  "OpenSSL 1.1.1zh "*) ;;
  *)
    echo "Apache-Test must use the Apache build's OpenSSL 1.1.1zh CLI; got: $OPENSSL_VERSION" >&2
    exit 1
    ;;
esac
{
  printf 'Apache-Test OpenSSL CLI: %s\n' "$OPENSSL_CMD"
  printf '%s\n' "$OPENSSL_VERSION"
} | tee "$LOG_DIR/openssl.log"
test "$(cd "$TESTS_DIR" && git rev-parse HEAD)" = "$EXPECTED_REV" || {
  echo "httpd-tests checkout is not the pinned revision $EXPECTED_REV" >&2
  exit 1
}

PATCH_SERIES="$REPO_DIR/tests/httpd-tests/patches/series"
while IFS= read -r patch_name || [ -n "$patch_name" ]; do
  [ -n "$patch_name" ] || continue
  case "$patch_name" in
    \#*) continue ;;
  esac
  patch_file="$REPO_DIR/tests/httpd-tests/patches/$patch_name"
  test -f "$patch_file" || {
    echo "Missing Apache-Test compatibility patch: $patch_file" >&2
    exit 1
  }
  (cd "$TESTS_DIR" && git apply --unidiff-zero --check "$patch_file")
  (cd "$TESTS_DIR" && git apply --unidiff-zero "$patch_file")
done < "$PATCH_SERIES"

cd "$TESTS_DIR"
if [ "$MODE" = package ]; then
  mkdir -p /etc/apache2/mods-enabled
  echo "=== Modules compiled into the installed package binary ==="
  "$HTTPD" -l
  enable_test_module() {
    local module=$1 load_file="/etc/apache2/mods-available/$1.load"
    if "$HTTPD" -l | grep -Fq "mod_$module.c"; then
      echo "mod_$module.c is statically linked into the package binary"
      return
    fi
    test -r "$load_file" || {
      echo "mod_$module.c is neither built in nor available as a package DSO" >&2
      exit 1
    }
    grep -Eq '^\s*LoadModule\s+\S+_module\s+\S+' "$load_file" || {
      echo "The packaged $module.load does not declare a module" >&2
      exit 1
    }
    if [ ! -e "/etc/apache2/mods-enabled/$module.load" ] &&
       [ ! -L "/etc/apache2/mods-enabled/$module.load" ]; then
      ln -s "../mods-available/$module.load" \
        "/etc/apache2/mods-enabled/$module.load"
    fi
    test -r "/etc/apache2/mods-enabled/$module.load" || {
      echo "Could not enable the package mod_$module DSO" >&2
      exit 1
    }
  }
  # ssl is required for TLS coverage; headers and version are used by the
  # pinned test configuration, which assumes these modules are built in.
  enable_test_module ssl
  enable_test_module headers
  enable_test_module version
  enable_test_module substitute

  test_config_parse="${APACHE_TEST_PERL5LIB:?APACHE_TEST_PERL5LIB must point to the pinned Apache-Test library}/Apache/TestConfigParse.pm"
  test -r "$test_config_parse" || {
    echo "Cannot read pinned Apache-Test config parser: $test_config_parse" >&2
    exit 1
  }
  perl - "$test_config_parse" <<'PERL'
use strict;
use warnings;

my $path = shift @ARGV or die "Apache-Test config parser path is missing\n";
open my $in, '<', $path or die "Cannot read $path: $!\n";
local $/;
my $source = <$in>;
close $in or die "Cannot close $path: $!\n";

my $marker = '# Register enabled package DSOs before generated test directives.';
exit 0 if index($source, $marker) >= 0;

my $needle = '    $self->get_httpd_static_modules;';
my $replacement = <<'PATCHED';
    $self->get_httpd_static_modules;
    # Register enabled package DSOs before generated test directives.
    if (-d '/etc/apache2/mods-enabled') {
        for my $load_file (glob('/etc/apache2/mods-enabled/*.load')) {
            open my $load, '<', $load_file or next;
            while (my $line = <$load>) {
                next unless $line =~ /^\s*LoadModule\s+\S+\s+(\S+)/;
                my $name = basename($1);
                $name =~ s/\.(s[ol]|dll)$/.c/;
                $name =~ s/^lib/mod_/;
                $name = $modname_alias{$name} if $modname_alias{$name};
                $self->{modules}->{$name} = 1;
            }
            close $load;
        }
        $self->preamble(Include => '/etc/apache2/mods-enabled/*.load');
    }
PATCHED
my $count = () = $source =~ /\Q$needle\E/g;
die "Expected one static-module scan in $path, found $count\n" unless $count == 1;
$source =~ s/\Q$needle\E/$replacement/;

open my $out, '>', $path or die "Cannot write $path: $!\n";
print {$out} $source or die "Cannot write $path: $!\n";
close $out or die "Cannot close $path: $!\n";
PERL
  echo "Apache-Test will load enabled package DSOs before generated directives"
fi

# Apache-Test 1.43 predates the OpenSSL command-line parsing and digest
# defaults needed by the pinned test suite on OpenSSL 1.1.1. Keep the fixture
# generator compatible with the OpenSSL used to build this Apache binary.
test_sslca=$(perl -MApache::TestSSLCA -e 'print $INC{"Apache/TestSSLCA.pm"}')
test -r "$test_sslca" || {
  echo "Cannot read Apache-Test SSL CA generator: $test_sslca" >&2
  exit 1
}
perl - "$test_sslca" <<'PERL'
use strict;
use warnings;

my $path = shift @ARGV or die "Apache-Test SSL CA generator path is missing\n";
open my $in, '<', $path or die "Cannot read $path: $!\n";
local $/;
my $source = <$in>;
close $in or die "Cannot close $path: $!\n";

my $old_gendsa = 'openssl gendsa => "dsa-param $out";';
my $new_gendsa = 'openssl gendsa => "$out dsa-param";';
if (index($source, $old_gendsa) >= 0) {
    my $count = () = $source =~ /\Q$old_gendsa\E/g;
    die "Expected one legacy gendsa command in $path, found $count\n"
        unless $count == 1;
    $source =~ s/\Q$old_gendsa\E/$new_gendsa/;
}
elsif (index($source, $new_gendsa) < 0) {
    die "Unrecognized Apache-Test gendsa command in $path\n";
}

my $old_digest = 'default_md       = md5          # which md to use.';
my $new_digest = 'default_md       = sha256       # digest accepted by current OpenSSL.';
if (index($source, $old_digest) >= 0) {
    my $count = () = $source =~ /\Q$old_digest\E/g;
    die "Expected one legacy CA digest setting in $path, found $count\n"
        unless $count == 1;
    $source =~ s/\Q$old_digest\E/$new_digest/;
}
elsif (index($source, $new_digest) < 0) {
    # Apache-Test 1.43 sets $dgst to sha256 before writing the CA config.
    # Accept that upstream form; it already emits the required digest.
    die "Unrecognized Apache-Test CA digest setting in $path\n"
        unless $source =~ /my\s+\$dgst\s*=\s*'sha256';/;
}

open my $out, '>', $path or die "Cannot write $path: $!\n";
print {$out} $source or die "Cannot write $path: $!\n";
close $out or die "Cannot close $path: $!\n";
PERL
echo "Apache-Test SSL fixtures use modern OpenSSL-compatible argument order and SHA-256"

perl Makefile.PL -apxs "$APXS" 2>&1 | tee "$LOG_DIR/configure.log"
make -j"$(nproc)" 2>&1 | tee "$LOG_DIR/build.log"

HTTPD_FOR_TESTS=$HTTPD
case "$MODE" in
  asan|fullstack)
    mode_env=("ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1:detect_stack_use_after_return=1"
      "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
    ;;
  tsan)
    mode_env=("TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1")
    ;;
  valgrind|massif|heaptrack)
    WRAPPER="$LOG_DIR/httpd-wrapper"
    case "$MODE" in
      valgrind)
        SUPPRESSIONS="$LOG_DIR/openssl-rand.supp"
        cat > "$SUPPRESSIONS" <<'SUPP'
{
   openssl_rand_drbg_stack_entropy_cond
   Memcheck:Cond
   ...
   fun:RAND_DRBG_*
}
{
   openssl_rand_drbg_stack_entropy_val8
   Memcheck:Value8
   ...
   fun:RAND_DRBG_*
}
SUPP
        cat > "$WRAPPER" <<EOF
#!/bin/sh
        exec valgrind --tool=memcheck --leak-check=full \\
  --show-leak-kinds=all --errors-for-leak-kinds=definite \\
  --keep-debuginfo=yes --leak-resolution=high --num-callers=40 \\
  --suppressions='$SUPPRESSIONS' --error-exitcode=99 \\
  --log-file='$LOG_DIR/valgrind-%p.log' '$HTTPD' "\$@"
EOF
        ;;
      massif)
        cat > "$WRAPPER" <<EOF
#!/bin/sh
        exec valgrind --tool=massif \\
  --massif-out-file='$LOG_DIR/massif.%p.out' '$HTTPD' "\$@"
EOF
        ;;
      heaptrack)
        HEAPTRACK_HELP=$(heaptrack --help 2>&1) || {
          echo "Could not query the installed heaptrack options." >&2
          exit 1
        }
        for option in --follow-children --no-timer-thread; do
          if ! grep -Fq -- "$option" <<< "$HEAPTRACK_HELP"; then
            echo "Installed heaptrack does not support required option $option." >&2
            heaptrack --help >&2 || true
            exit 1
          fi
        done
        cat > "$WRAPPER" <<EOF
#!/bin/sh
for arg do
  case "\$arg" in
    -v|-V|-l|-L|-h|-t)
      exec '$HTTPD' "\$@"
      ;;
  esac
done
prefix=\${APACHE_TEST_HEAPTRACK_PREFIX:-'$LOG_DIR/heaptrack'}
exec heaptrack --follow-children --no-timer-thread \\
  --output "\$prefix" '$HTTPD' "\$@"
EOF
        ;;
    esac
    chmod 755 "$WRAPPER"
    HTTPD_FOR_TESTS=$WRAPPER
    mode_env=()
    ;;
  package)
    # Run the installed production package without sanitizer or profiler.
    mode_env=()
    ;;
  *)
    echo "Unknown Apache-Test run mode: $MODE" >&2
    exit 2
    ;;
esac

if [ "$(id -u)" -eq 0 ]; then
  chown -R www-data:www-data "$TESTS_DIR" "$ARTIFACT_DIR"
  if [ "$ITK_MPM" -eq 1 ]; then
    command -v setpriv >/dev/null 2>&1 || {
      echo "setpriv is required to run the ITK Apache-Test suite as www-data with ambient capabilities" >&2
      exit 1
    }
    ITK_CAPS='+setuid,+setgid,+setpcap,+dac_read_search,+sys_nice'
    # Apache-Test rejects a root harness, while ITK's children need these
    # capabilities when cap_set_proc() narrows their permitted set. Ambient
    # capabilities keep the harness non-root without marking httpd privileged
    # (which would put the ASan/LSan binary into secure-exec mode).
    run_as() {
      setpriv --reuid=www-data --regid=www-data --init-groups \
        --inh-caps="$ITK_CAPS" --ambient-caps="$ITK_CAPS" -- "$@"
    }
    echo "Running Apache-Test as www-data with ambient ITK capabilities: ${ITK_CAPS#+}"
  else
    if command -v runuser >/dev/null 2>&1; then
      runuser_path=$(command -v runuser)
    elif [ -x /sbin/runuser ]; then
      runuser_path=/sbin/runuser
    elif [ -x /usr/sbin/runuser ]; then
      runuser_path=/usr/sbin/runuser
    else
      runuser_path=
    fi
    if [ -n "$runuser_path" ]; then
      run_as() { "$runuser_path" -u www-data -- "$@"; }
    elif [ -x /bin/su ] && [ -x /bin/bash ]; then
      # Legacy util-linux lacks runuser; pass a fully quoted command to su.
      run_as() {
        local command
        printf -v command '%q ' "$@"
        /bin/su -s /bin/bash -c "exec $command" www-data
      }
    else
      echo "Neither runuser nor a usable su is available to run Apache-Test as www-data" >&2
      exit 1
    fi
  fi
else
  run_as() { "$@"; }
fi

capture_test_logs() {
  if [ -d "$TESTS_DIR/t/logs" ]; then
    rm -rf "$LOG_DIR/t-logs-on-exit"
    cp -a "$TESTS_DIR/t/logs" "$LOG_DIR/t-logs-on-exit" 2>/dev/null || true
  fi
}
trap capture_test_logs EXIT

run_suite() {
  if [ "$MODE" = package ]; then
    run_as env \
      HOME="$TESTS_DIR" RANDFILE="$TESTS_DIR/.rnd" \
      PERL5LIB="${PERL5LIB:-}" \
      APACHE_TEST_OPENSSL_CMD="$OPENSSL_CMD" \
      APACHE_TEST_HTTPD="$HTTPD_FOR_TESTS" \
      APACHE_TEST_HEAPTRACK_PREFIX="${APACHE_TEST_HEAPTRACK_PREFIX:-$LOG_DIR/heaptrack-main}" \
      perl "$TESTS_DIR/t/TEST" "$@"
  else
    run_as env \
      HOME="$TESTS_DIR" RANDFILE="$TESTS_DIR/.rnd" \
      PERL5LIB="${PERL5LIB:-}" \
      APACHE_TEST_OPENSSL_CMD="$OPENSSL_CMD" \
      APACHE_TEST_HTTPD="$HTTPD_FOR_TESTS" \
      APACHE_TEST_HEAPTRACK_PREFIX="${APACHE_TEST_HEAPTRACK_PREFIX:-$LOG_DIR/heaptrack-main}" \
      "${mode_env[@]}" \
      perl "$TESTS_DIR/t/TEST" "$@"
  fi
}

run_suite -clean 2>&1 | tee "$LOG_DIR/clean.log"
APACHE_TEST_HEAPTRACK_PREFIX="$LOG_DIR/heaptrack-main"
export APACHE_TEST_HEAPTRACK_PREFIX
set +e
run_suite -httpd "$HTTPD_FOR_TESTS" 2>&1 | tee "$RUN_LOG"
test_status=${PIPESTATUS[0]}
set -e

if [ "$MODE" = package ] &&
   [ ! -s "$TESTS_DIR/t/conf/ssl/ca/asf/proxy/client_ok.pem" ]; then
  echo "Apache-Test did not generate the SSL proxy client certificate; package mod_ssl discovery or OpenSSL setup failed" >&2
  test_status=1
fi

cp -a "$TESTS_DIR/t/logs" "$LOG_DIR/t-logs" 2>/dev/null || true
cp -a "$TESTS_DIR/t/conf/httpd.conf" "$LOG_DIR/generated-httpd.conf" 2>/dev/null || true

if [ "$MODE" = package ]; then
  if grep -R -E 'Segmentation fault|child pid .* exit signal (Segmentation fault|Aborted)|core dumped' "$LOG_DIR"; then
    echo "Apache-Test detected a crashed packaged server process" >&2
    exit 1
  fi
else
  if grep -R -E \
    'ERROR: AddressSanitizer|ERROR: LeakSanitizer|WARNING: ThreadSanitizer:|ThreadSanitizer: (data race|reported)|runtime error:|Invalid read|Invalid write|Invalid jump|Invalid free|Use of uninitialised value|Conditional jump or move depends on uninitialised|child pid .* exit signal|Segmentation fault|AddressSanitizer.*DEADLYSIGNAL' \
    "$LOG_DIR"; then
    echo "Runtime or sanitizer failure found in Apache-Test logs" >&2
    exit 1
  fi
fi

if [ "$MODE" = valgrind ]; then
  vg_logs=("$LOG_DIR"/valgrind-*.log)
  if [ ! -e "${vg_logs[0]}" ]; then
    echo "Valgrind produced no server-process reports" >&2
    exit 1
  fi
  for vg_log in "${vg_logs[@]}"; do
    [ -s "$vg_log" ] || { echo "Empty Valgrind report: $vg_log" >&2; exit 1; }
    if ! grep -Eq '^(==[0-9]+== )?ERROR SUMMARY: [0-9]+ errors?' "$vg_log"; then
      # Apache can fork a child that exits during startup before it executes
      # the server code. Valgrind leaves only its six-line process header for
      # that child, with no heap activity to summarize. Accept only that exact
      # header shape; any substantive partial report remains an error.
      if awk '
        /^==[0-9]+== Memcheck, a memory error detector$/ { memcheck=1; next }
        /^==[0-9]+== Copyright \(C\)/ { next }
        /^==[0-9]+== Using Valgrind-/ { next }
        /^==[0-9]+== Command: / { command=1; next }
        /^==[0-9]+== Parent PID: / { parent=1; next }
        /^==[0-9]+== ?$/ { next }
        /^$/ { next }
        { invalid=1 }
        END { exit !(memcheck && command && parent && !invalid) }
      ' "$vg_log"; then
        echo "Valgrind child exited before server startup completed: $vg_log"
        continue
      fi
      echo "Incomplete Valgrind report (missing ERROR SUMMARY): $vg_log" >&2
      exit 1
    fi
    if grep -Eq '^(==[0-9]+== )?ERROR SUMMARY: [1-9][0-9]* errors?' "$vg_log"; then
      echo "Valgrind errors found in $vg_log" >&2
      exit 1
    fi
  done
fi

if [ "$test_status" -ne 0 ]; then
  mapfile -t failed_tests < <(
    sed -nE 's/^# Failed test [0-9]+ in (t\/[^ ]+\.t) at line [0-9]+.*/\1/p' "$RUN_LOG" |
      sort -u
  )
  if [ "${#failed_tests[@]}" -gt 0 ]; then
    echo "Re-running failed Apache-Test files with verbose diagnostics: ${failed_tests[*]}" \
      | tee "$LOG_DIR/failed-tests.txt"
    run_suite -clean 2>&1 | tee "$LOG_DIR/failed-tests-clean.log"
    APACHE_TEST_HEAPTRACK_PREFIX="$LOG_DIR/heaptrack-verbose"
    export APACHE_TEST_HEAPTRACK_PREFIX
    set +e
    run_suite -verbose "${failed_tests[@]}" 2>&1 \
      | tee "$LOG_DIR/failed-tests-verbose.log"
    verbose_status=${PIPESTATUS[0]}
    set -e
    cp -a "$TESTS_DIR/t/logs" "$LOG_DIR/t-logs-verbose" 2>/dev/null || true
    if [ "$verbose_status" -ne 0 ]; then
      echo "Verbose Apache-Test replay exited with status $verbose_status" >&2
    fi
    failure_pattern='ERROR: AddressSanitizer|ERROR: LeakSanitizer|WARNING: ThreadSanitizer:|ThreadSanitizer: (data race|reported)|runtime error:|Invalid read|Invalid write|Invalid jump|Invalid free|Use of uninitialised value|Conditional jump or move depends on uninitialised|child pid .* exit signal|Segmentation fault|AddressSanitizer.*DEADLYSIGNAL'
    if [ "$MODE" = package ]; then
      failure_pattern='Segmentation fault|child pid .* exit signal (Segmentation fault|Aborted)|core dumped'
    fi
    if grep -R -E "$failure_pattern" \
      "$LOG_DIR/failed-tests-verbose.log" "$LOG_DIR/t-logs-verbose"; then
      echo "Runtime or sanitizer failure found during verbose Apache-Test replay" >&2
      exit 1
    fi
  fi
  echo "Apache-Test failed with status $test_status; see $RUN_LOG and failed-tests-verbose.log" >&2
  exit "$test_status"
fi

# A successful process exit is not enough: require the actual TAP summary from
# the complete suite and at least one assertion so an empty/early run cannot
# be reported as a passing verification.
tap_summary=$(grep -E '^Files=[0-9]+,[[:space:]]*Tests=[0-9]+' "$RUN_LOG" | tail -n 1 || true)
tap_result=$(grep -E '^Result: (PASS|FAIL)$' "$RUN_LOG" | tail -n 1 || true)
if [[ ! "$tap_summary" =~ ^Files=([0-9]+),[[:space:]]*Tests=([0-9]+) ]]; then
  echo "Apache-Test exited successfully but did not produce a valid Files/Tests summary" >&2
  exit 1
fi
tap_files=${BASH_REMATCH[1]}
tap_tests=${BASH_REMATCH[2]}
if [ "$tap_files" -eq 0 ] || [ "$tap_tests" -eq 0 ] || [ "$tap_result" != "Result: PASS" ]; then
  echo "Apache-Test summary is incomplete or failing: ${tap_summary:-missing}; ${tap_result:-missing}" >&2
  exit 1
fi
echo "Apache-Test TAP summary: $tap_summary; $tap_result"

if [ "$MODE" = massif ]; then
  for profile in "$LOG_DIR"/massif.*.out; do
    [ -f "$profile" ] || continue
    ms_print "$profile" > "$profile.txt"
  done
fi

if [ "$MODE" = heaptrack ]; then
  found=0
  profiles=0
  allocation_profiles=0
  for profile in "$LOG_DIR"/heaptrack*; do
    [ -f "$profile" ] || continue
    case "$profile" in *.txt|*.folded) continue ;; esac
    if [ ! -s "$profile" ]; then
      echo "Ignoring empty per-process heaptrack profile (no allocation events): $profile" >&2
      continue
    fi
    profile=$(bash "$REPO_DIR/scripts/render_heaptrack_profile.sh" "$profile")
    test -f "$profile.leaks.folded"
    if python3 "$REPO_DIR/scripts/check_heaptrack_profile.py" "$profile.txt"; then
      allocation_profiles=$((allocation_profiles + 1))
    fi
    found=1
    profiles=$((profiles + 1))
    echo "Heaptrack profile: $profile"
  done
  [ "$found" -eq 1 ] || { echo "No heaptrack profiles were produced" >&2; exit 1; }
  if [ "$profiles" -lt 2 ]; then
    echo "Heaptrack followed no child process; Apache-Test request workers were not profiled." >&2
    exit 1
  fi
  echo "Heaptrack produced $profiles process profiles (including server children)."
  if [ "$allocation_profiles" -eq 0 ]; then
    echo "Heaptrack produced valid profiles but no allocation events were reported." >&2
    exit 1
  fi
  echo "Heaptrack recorded allocation events in $allocation_profiles process profile(s); zero live allocations are permitted."
fi

echo "Apache-Test completed from $EXPECTED_REV (mode=$MODE). Logs: $LOG_DIR"
