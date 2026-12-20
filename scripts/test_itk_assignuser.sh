#!/bin/bash
# Verify the effective credentials selected by packaged mpm-itk.
set -euo pipefail

HTTPD=$1
MODULE_DIR=$2
WORK=$3
PORT=$4
mkdir -p "$WORK/www"
chmod 755 "$WORK" "$WORK/www"
active_conf=
active_pidfile=
active_pid=
cleanup() {
  if [ -n "$active_conf" ] && [ -f "$active_pidfile" ]; then
    "$HTTPD" -f "$active_conf" -k stop >/dev/null 2>&1 || true
    if [ -n "$active_pid" ]; then
      for _ in $(seq 1 150); do
        ! kill -0 "$active_pid" 2>/dev/null && break
        sleep 0.1
      done
    fi
  fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cat > "$WORK/www/uid.cgi" <<'CGI'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
printf 'UID=%s\nGID=%s\n' "$(id -u)" "$(id -g)"
CGI
chmod 755 "$WORK/www/uid.cgi"

for identity in 'nobody nogroup' 'www-data www-data'; do
  set -- $identity
  assigned_user=$1
  assigned_group=$2
  expected_uid=$(id -u "$assigned_user")
  expected_gid=$(getent group "$assigned_group" | cut -d: -f3)
  if [ -z "$expected_gid" ]; then
    echo "[itk] no such group: $assigned_group" >&2
    exit 1
  fi
  pidfile="$WORK/$assigned_user.pid"
  conf="$WORK/$assigned_user.conf"
  cat > "$conf" <<CONF
ServerRoot /etc/apache2
PidFile $pidfile
Listen 127.0.0.1:$PORT
ServerName localhost
User www-data
Group www-data
LoadModule authz_host_module $MODULE_DIR/mod_authz_host.so
LoadModule cgi_module $MODULE_DIR/mod_cgi.so
ErrorLog $WORK/$assigned_user.error.log
LogLevel warn
DocumentRoot $WORK/www
AssignUserID $assigned_user $assigned_group
<Directory $WORK/www>
    Order allow,deny
    Allow from all
    Options +ExecCGI
    SetHandler cgi-script
</Directory>
CONF
  echo "[itk] checking AssignUserID $assigned_user:$assigned_group"
  active_conf=$conf
  active_pidfile=$pidfile
  error_log="$WORK/$assigned_user.error.log"
  if ! "$HTTPD" -f "$conf" -t; then
    echo "[itk] Apache rejected the AssignUserID test configuration:" >&2
    cat "$error_log" >&2 2>/dev/null || true
    exit 1
  fi
  if ! "$HTTPD" -f "$conf" -k start; then
    echo "[itk] Apache failed to start for AssignUserID $assigned_user:$assigned_group:" >&2
    cat "$error_log" >&2 2>/dev/null || true
    exit 1
  fi
  for _ in $(seq 1 40); do
    [ -s "$pidfile" ] && break
    sleep 0.25
  done
  if [ ! -s "$pidfile" ]; then
    echo "[itk] Apache did not create its PID file for $assigned_user:$assigned_group" >&2
    cat "$error_log" >&2 2>/dev/null || true
    exit 1
  fi
  active_pid=$(cat "$pidfile")
  python - "$PORT" "$expected_uid" "$expected_gid" <<'PY'
import sys, time, urllib2
port, uid, gid = sys.argv[1:]
url = 'http://127.0.0.1:%s/uid.cgi' % port
last = None
for _ in range(40):
    try:
        response = urllib2.urlopen(url, timeout=2)
        body = response.read()
        code = response.getcode()
        response.close()
        expected = 'UID=%s\nGID=%s\n' % (uid, gid)
        if code != 200 or expected not in body:
            raise AssertionError('unexpected CGI identity: %r' % body)
        break
    except Exception as error:
        last = error
        time.sleep(0.25)
else:
    raise SystemExit('AssignUserID runtime check failed: %s' % last)
PY
  "$HTTPD" -f "$conf" -k stop
  for _ in $(seq 1 150); do
    ! kill -0 "$active_pid" 2>/dev/null && break
    sleep 0.1
  done
  if kill -0 "$active_pid" 2>/dev/null; then
    echo "[itk] master process $active_pid did not stop cleanly" >&2
    exit 1
  fi
  rm -f "$pidfile"
  active_conf=
  active_pidfile=
  active_pid=
done
