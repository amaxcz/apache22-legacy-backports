#!/bin/bash
# Exercise installed MPM binaries with a real request and a clean stop.
set -euo pipefail

MODULE_DIR=${1:-/usr/lib/apache2/modules}
WORK=$(mktemp -d /tmp/apache2-mpm-live.XXXXXX)
cleanup() {
  for pidfile in "$WORK"/*.pid; do
    [ -f "$pidfile" ] || continue
    mpm=${pidfile##*/}
    mpm=${mpm%.pid}
    bin="/usr/lib/apache2/mpm-$mpm/apache2"
    "$bin" -f "$WORK/$mpm.conf" -k stop >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

for mpm in prefork worker event itk; do
  bin="/usr/lib/apache2/mpm-$mpm/apache2"
  [ -x "$bin" ] || { echo "Missing installed $mpm MPM binary: $bin" >&2; exit 1; }
  case "$mpm" in
    prefork) offset=0 ;;
    worker)  offset=1 ;;
    event)   offset=2 ;;
    itk)     offset=3 ;;
  esac
  port=$((18100 + offset))
  pidfile="$WORK/$mpm.pid"
  mkdir -p "$WORK/$mpm/www"
  printf 'MPM_RUNTIME_%s_OK\n' "$mpm" > "$WORK/$mpm/www/index.html"
  chmod 755 "$WORK" "$WORK/$mpm" "$WORK/$mpm/www"
  chmod 644 "$WORK/$mpm/www/index.html"
  cat > "$WORK/$mpm.conf" <<CONF
ServerRoot /etc/apache2
PidFile $pidfile
Listen 127.0.0.1:$port
ServerName localhost
User www-data
Group www-data
LoadModule authz_host_module $MODULE_DIR/mod_authz_host.so
ErrorLog $WORK/$mpm/error.log
LogLevel warn
DocumentRoot $WORK/$mpm/www
<Directory $WORK/$mpm/www>
    Order allow,deny
    Allow from all
</Directory>
CONF
  echo "[$mpm] starting packaged MPM on 127.0.0.1:$port"
  "$bin" -f "$WORK/$mpm.conf" -k start
  python - "$port" "$mpm" <<'PY'
import sys, time, urllib2
port, mpm = sys.argv[1:]
url = 'http://127.0.0.1:%s/index.html' % port
last = None
for _ in range(40):
    try:
        request = urllib2.Request(url, headers={'Connection': 'close'})
        response = urllib2.urlopen(request, timeout=2)
        body = response.read()
        response.close()
        assert response.getcode() == 200 and ('MPM_RUNTIME_%s_OK' % mpm) in body
        break
    except Exception as error:
        last = error
        time.sleep(0.25)
else:
    raise SystemExit('HTTP request failed for %s: %s' % (mpm, last))
PY
  master_pid=$(cat "$pidfile")
  "$bin" -f "$WORK/$mpm.conf" -k stop
  for _ in $(seq 1 150); do
    ! kill -0 "$master_pid" 2>/dev/null && break
    sleep 0.1
  done
  if kill -0 "$master_pid" 2>/dev/null; then
    echo "[$mpm] master process $master_pid did not stop cleanly" >&2
    exit 1
  fi
  rm -f "$pidfile"
  echo "[$mpm] request and stop passed"
  if [ "$mpm" = itk ]; then
    bash "$(dirname "$0")/test_itk_assignuser.sh" "$bin" "$MODULE_DIR" "$WORK/itk" "$((port + 10))"
  fi
done
