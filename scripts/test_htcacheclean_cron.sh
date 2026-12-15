#!/bin/bash
# Exercise the installed cron wrapper with default and explicit user options.
set -euo pipefail

CRON_SCRIPT=/etc/cron.daily/apache2
[ -x "$CRON_SCRIPT" ] || { echo "Missing $CRON_SCRIPT" >&2; exit 1; }

WORK=$(mktemp -d /tmp/htcacheclean-cron.XXXXXX)
DEFAULTS="$WORK/apache2.defaults"
TEST_CRON="$WORK/apache2-cron-capture"
restore() {
  rm -rf "$WORK"
}
trap restore EXIT

write_defaults() {
  cat > "$DEFAULTS" <<EOF
HTCACHECLEAN_RUN=yes
HTCACHECLEAN_MODE=cron
HTCACHECLEAN_PATH='$WORK/cache dir'
HTCACHECLEAN_SIZE=1M
HTCACHECLEAN_OPTIONS='$1'
EOF
}

mkdir -p "$WORK/cache dir"
chmod 755 "$WORK" "$WORK/cache dir"

cat > "$WORK/htcacheclean-capture" <<'CAPTURE'
#!/bin/sh
printf '%s\n' "$@" > "$HTCACHECLEAN_CAPTURE"
CAPTURE
chmod 755 "$WORK/htcacheclean-capture"
sed \
  -e "s|/etc/default/apache2|$DEFAULTS|g" \
  -e "s|/usr/sbin/htcacheclean|$WORK/htcacheclean-capture|g" \
  "$CRON_SCRIPT" > "$TEST_CRON"
chmod 755 "$TEST_CRON"
grep -F "$DEFAULTS" "$TEST_CRON" >/dev/null || {
  echo "Could not redirect cron wrapper's defaults file into the test directory" >&2
  exit 1
}

echo "=== htcacheclean cron: configured user, quoted path ==="
write_defaults ""
HTCACHECLEAN_CAPTURE="$WORK/args" "$TEST_CRON"
grep -Fx -- "-p$WORK/cache dir" "$WORK/args" >/dev/null
grep -Fx -- "-l1M" "$WORK/args" >/dev/null
grep -Fx -- "-uwww-data" "$WORK/args" >/dev/null
HTCACHECLEAN_CAPTURE="$WORK/args" "$TEST_CRON"

echo "=== htcacheclean cron: explicit -u is preserved ==="
write_defaults "-u www-data"
HTCACHECLEAN_CAPTURE="$WORK/args" "$TEST_CRON"
grep -Fx -- "-u" "$WORK/args" >/dev/null
grep -Fx -- "www-data" "$WORK/args" >/dev/null
if grep -Fx -- "-uwww-data" "$WORK/args" >/dev/null; then
  echo "cron wrapper duplicated an explicit -u option" >&2
  exit 1
fi
HTCACHECLEAN_CAPTURE="$WORK/args" "$TEST_CRON"

echo "htcacheclean cron runtime checks passed"
