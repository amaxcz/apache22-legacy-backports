#!/bin/bash
# Live regression for packaged shared DSOs: TLS session cache, Digest state,
# balancer and forensic logging across graceful and child recycling.
set -euo pipefail

HTTPD=${1:?usage: test_mod_ssl_runtime.sh /path/to/apache2 /path/to/mod_ssl.so}
MODSSL=${2:?usage: test_mod_ssl_runtime.sh /path/to/apache2 /path/to/mod_ssl.so}
MODAUTHZ=${3:-/usr/lib/apache2/modules/mod_authz_host.so}
OPENSSL_CMD=${4:-${APACHE_TEST_OPENSSL_CMD:-openssl}}
MODULE_DIR=$(dirname "$MODSSL")
KEEP_WORK=${KEEP_WORK:-0}
WORK=$(mktemp -d /tmp/apache2-modssl-live.XXXXXX)
PORT=18089
HTTP_PORT=18090
PIDFILE="$WORK/httpd.pid"
cleanup() {
  status=$?
  trap - EXIT TERM INT
  if [ -f "$PIDFILE" ]; then
    timeout --signal=TERM --kill-after=2s 3s \
      "$HTTPD" -f "$WORK/httpd.conf" -k stop >/dev/null 2>&1 || true
  fi
  if [ "$KEEP_WORK" = 1 ] || [ "$status" -ne 0 ]; then
    echo "[DSO] Diagnostic files retained in $WORK (status=$status)" >&2
    if [ -f "$WORK/error.log" ]; then
      echo "[DSO] error.log:" >&2
      tail -n 100 "$WORK/error.log" >&2 || true
    fi
    if [ -f "$WORK/access-pids.log" ]; then
      echo "[DSO] request worker PIDs:" >&2
      tail -n 40 "$WORK/access-pids.log" >&2 || true
    fi
    ps -eo pid,ppid,stat,wchan:24,args | grep -E '[a]pache2|[h]ttpd' >&2 || true
  else
    rm -rf "$WORK"
  fi
  return "$status"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

mkdir -p "$WORK/www"
chmod 755 "$WORK" "$WORK/www"
printf 'MODSSL_DSO_RUNTIME_OK\n' > "$WORK/www/index.html"
chmod 644 "$WORK/www/index.html"
"$OPENSSL_CMD" genrsa -aes256 -passout pass:audit-rsa-pass \
  -out "$WORK/server-rsa.key" 2048 >/dev/null 2>&1
"$OPENSSL_CMD" req -new -x509 -days 1 -subj /CN=localhost \
  -key "$WORK/server-rsa.key" -passin pass:audit-rsa-pass \
  -out "$WORK/server-rsa.crt" >/dev/null 2>&1
"$OPENSSL_CMD" ecparam -name prime256v1 -genkey -noout \
  -out "$WORK/server-ecc-unencrypted.key"
"$OPENSSL_CMD" ec -aes256 -passout pass:audit-ecc-pass \
  -in "$WORK/server-ecc-unencrypted.key" -out "$WORK/server-ecc.key" >/dev/null 2>&1
"$OPENSSL_CMD" req -new -x509 -days 1 -subj /CN=localhost \
  -key "$WORK/server-ecc.key" -passin pass:audit-ecc-pass \
  -out "$WORK/server-ecc.crt" >/dev/null 2>&1
cat > "$WORK/passphrase.sh" <<'EOF'
#!/bin/sh
case "$2" in
  RSA) printf '%s\n' audit-rsa-pass ;;
  ECC) printf '%s\n' audit-ecc-pass ;;
  *) exit 1 ;;
esac
EOF
chmod 700 "$WORK/passphrase.sh"
chmod 600 "$WORK/server-rsa.key" "$WORK/server-ecc.key" \
  "$WORK/server-ecc-unencrypted.key"
chmod 644 "$WORK/server-rsa.crt" "$WORK/server-ecc.crt"
cat "$WORK/server-rsa.crt" "$WORK/server-ecc.crt" > "$WORK/server-ca.pem"
printf 'Forensic log test\n' > "$WORK/www/forensic.txt"
printf 'secret\nsecret\n' | htdigest -c "$WORK/htdigest" testrealm testuser >/dev/null
chmod 644 "$WORK/htdigest"

cat > "$WORK/httpd.conf" <<EOF
ServerRoot /etc/apache2
PidFile $PIDFILE
Listen 127.0.0.1:$PORT
Listen 127.0.0.1:$HTTP_PORT
ServerName localhost
User www-data
Group www-data
StartServers 1
MinSpareServers 1
MaxSpareServers 2
MaxRequestsPerChild 2
LoadModule authz_host_module $MODAUTHZ
LoadModule authn_file_module $MODULE_DIR/mod_authn_file.so
LoadModule authz_user_module $MODULE_DIR/mod_authz_user.so
LoadModule auth_digest_module $MODULE_DIR/mod_auth_digest.so
LoadModule proxy_module $MODULE_DIR/mod_proxy.so
LoadModule proxy_balancer_module $MODULE_DIR/mod_proxy_balancer.so
LoadModule proxy_http_module $MODULE_DIR/mod_proxy_http.so
LoadModule log_forensic_module $MODULE_DIR/mod_log_forensic.so
LoadModule ssl_module $MODSSL
ErrorLog $WORK/error.log
LogLevel info
ForensicLog $WORK/forensic.log
SSLMutex default
SSLSessionCache shmcb:$WORK/ssl_scache(512000)
SSLPassPhraseDialog exec:$WORK/passphrase.sh
SSLProtocol all +TLSv1.3
LogFormat "%P" pid_only
CustomLog $WORK/access-pids.log pid_only
DocumentRoot $WORK/www
<Directory $WORK/www>
    Order allow,deny
    Allow from all
</Directory>
<Directory $WORK/www>
    <Files forensic.txt>
        AuthType Digest
        AuthName "testrealm"
        AuthDigestDomain /
        AuthDigestProvider file
        AuthUserFile $WORK/htdigest
        Require valid-user
    </Files>
</Directory>
ProxyRequests Off
<Proxy balancer://audit-test>
    BalancerMember http://127.0.0.1:$HTTP_PORT
</Proxy>
ProxyPass /balancer/ balancer://audit-test/
<VirtualHost 127.0.0.1:$PORT>
    SSLEngine on
    SSLCertificateFile $WORK/server-rsa.crt
    SSLCertificateKeyFile $WORK/server-rsa.key
    SSLCertificateFile $WORK/server-ecc.crt
    SSLCertificateKeyFile $WORK/server-ecc.key
</VirtualHost>
EOF

echo "[mod_ssl] Confirming shared DSO is selected"
if MODULE_LIST=$("$HTTPD" -M -f "$WORK/httpd.conf" 2>&1); then
  :
else
  status=$?
  printf '%s\n' "$MODULE_LIST" >&2
  echo "ERROR: httpd -M exited with status $status" >&2
  exit "$status"
fi
printf '%s\n' "$MODULE_LIST"
if [[ "$MODULE_LIST" != *"ssl_module (shared)"* ]]; then
  echo "ERROR: httpd -M did not report ssl_module (shared)" >&2
  exit 1
fi
for module in auth_digest_module proxy_module proxy_balancer_module proxy_http_module log_forensic_module; do
  if [[ "$MODULE_LIST" != *"$module (shared)"* ]]; then
    echo "ERROR: httpd -M did not report $module (shared)" >&2
    exit 1
  fi
done
"$HTTPD" -t -f "$WORK/httpd.conf"
echo "[mod_ssl] Starting live HTTPS server with MaxRequestsPerChild=2"
set +e
timeout --signal=TERM --kill-after=5 90 \
  "$HTTPD" -f "$WORK/httpd.conf" -k start
start_status=$?
set -e
if [ "$start_status" -ne 0 ]; then
  echo "ERROR: packaged httpd did not return from startup (status=$start_status)" >&2
  exit 1
fi
echo "[mod_ssl] httpd start command returned"

request_tls() {
  local response
  response=$(printf 'GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n' | \
    timeout 4 "$OPENSSL_CMD" s_client -quiet -connect "127.0.0.1:$PORT" \
      -servername localhost -verify_hostname localhost -verify_return_error \
      -CAfile "$WORK/server-ca.pem" 2>/dev/null || true)
  printf '%s' "$response" | grep -q 'MODSSL_DSO_RUNTIME_OK'
}
certificate_fingerprint() {
  "$OPENSSL_CMD" x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//'
}
request_tls13() {
  local response
  response=$(printf 'GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n' | \
    timeout 10 "$OPENSSL_CMD" s_client -quiet -tls1_3 -connect "127.0.0.1:$PORT" \
      -servername localhost -verify_hostname localhost -verify_return_error \
      -CAfile "$WORK/server-ca.pem" 2>"$WORK/tls13-client.log" || true)
  if ! printf '%s' "$response" | grep -q 'MODSSL_DSO_RUNTIME_OK'; then
    echo "ERROR: TLS 1.3 handshake or HTTP response failed" >&2
    cat "$WORK/tls13-client.log" >&2
    printf '%s\n' "$response" | tail -n 40 >&2
    return 1
  fi
}
request_ecc_tls() {
  local fingerprint
  printf 'GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n' | \
    timeout 10 "$OPENSSL_CMD" s_client -tls1_2 -ign_eof -showcerts \
      -cipher ECDHE-ECDSA-AES128-SHA -connect "127.0.0.1:$PORT" \
      -servername localhost -verify_hostname localhost -verify_return_error \
      -CAfile "$WORK/server-ca.pem" > "$WORK/ecc-response.txt" 2>"$WORK/ecc-client.log" || true
  if ! grep -q -- '-----BEGIN CERTIFICATE-----' "$WORK/ecc-response.txt"; then
    echo "ERROR: TLS 1.2 ECDSA request returned no certificate" >&2
    cat "$WORK/ecc-client.log" "$WORK/ecc-response.txt" >&2
    return 1
  fi
  fingerprint=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' \
    "$WORK/ecc-response.txt" | "$OPENSSL_CMD" x509 -noout -fingerprint -sha256 | sed 's/.*=//') || {
      echo "ERROR: Could not parse TLS 1.2 ECDSA certificate" >&2
      cat "$WORK/ecc-client.log" "$WORK/ecc-response.txt" >&2
      return 1
    }
  [ "$fingerprint" = "$ECC_EXPECTED_FP" ] || {
    echo "ERROR: TLS 1.2 ECDSA served certificate fingerprint $fingerprint; expected $ECC_EXPECTED_FP" >&2
    return 1
  }
  if ! grep -q 'MODSSL_DSO_RUNTIME_OK' "$WORK/ecc-response.txt"; then
    echo "ERROR: TLS 1.2 ECDSA request returned no expected HTTP body" >&2
    cat "$WORK/ecc-client.log" "$WORK/ecc-response.txt" >&2
    return 1
  fi
}
request_rsa_tls() {
  local fingerprint
  printf 'GET /index.html HTTP/1.0\r\nHost: localhost\r\n\r\n' | \
    timeout 10 "$OPENSSL_CMD" s_client -tls1_2 -ign_eof -showcerts \
      -cipher ECDHE-RSA-AES128-SHA -connect "127.0.0.1:$PORT" \
      -servername localhost -verify_hostname localhost -verify_return_error \
      -CAfile "$WORK/server-ca.pem" > "$WORK/rsa-response.txt" 2>"$WORK/rsa-client.log" || true
  if ! grep -q -- '-----BEGIN CERTIFICATE-----' "$WORK/rsa-response.txt"; then
    echo "ERROR: TLS 1.2 RSA request returned no certificate" >&2
    cat "$WORK/rsa-client.log" "$WORK/rsa-response.txt" >&2
    return 1
  fi
  fingerprint=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' \
    "$WORK/rsa-response.txt" | "$OPENSSL_CMD" x509 -noout -fingerprint -sha256 | sed 's/.*=//') || {
      echo "ERROR: Could not parse TLS 1.2 RSA certificate" >&2
      cat "$WORK/rsa-client.log" "$WORK/rsa-response.txt" >&2
      return 1
    }
  [ "$fingerprint" = "$RSA_EXPECTED_FP" ] || {
    echo "ERROR: TLS 1.2 RSA served certificate fingerprint $fingerprint; expected $RSA_EXPECTED_FP" >&2
    return 1
  }
  if ! grep -q 'MODSSL_DSO_RUNTIME_OK' "$WORK/rsa-response.txt"; then
    echo "ERROR: TLS 1.2 RSA request returned no expected HTTP body" >&2
    cat "$WORK/rsa-client.log" "$WORK/rsa-response.txt" >&2
    return 1
  fi
}
wait_ready() {
  local i
  for i in $(seq 1 24); do
    if request_tls; then return 0; fi
    sleep 0.25
  done
  echo "ERROR: HTTPS endpoint did not become ready" >&2
  echo "[mod_ssl] error.log lines: $(wc -l < "$WORK/error.log" | tr -d ' ')" >&2
  tail -n 100 "$WORK/error.log" >&2 || true
  ps -eo pid,ppid,stat,wchan:24,args | grep -E '[a]pache2|[h]ttpd' >&2 || true
  return 1
}

wait_ready
RSA_EXPECTED_FP=$(certificate_fingerprint "$WORK/server-rsa.crt")
ECC_EXPECTED_FP=$(certificate_fingerprint "$WORK/server-ecc.crt")
for _ in 1 2 3 4; do request_tls; done
echo "[mod_ssl] Checking TLS 1.3"
request_tls13
echo "[mod_ssl] Checking TLS 1.2 RSA certificate selection"
request_rsa_tls
echo "[mod_ssl] Checking TLS 1.2 ECDSA certificate selection"
request_ecc_tls
python - "$HTTP_PORT" <<'PY'
import sys, urllib2
url = 'http://127.0.0.1:%s/balancer/index.html' % sys.argv[1]
response = urllib2.urlopen(url, timeout=5)
body = response.read()
response.close()
assert 'MODSSL_DSO_RUNTIME_OK' in body
PY
MASTER_PID=$(cat "$PIDFILE")
grep -q 'mod_ssl\.so' "/proc/$MASTER_PID/maps"
cat "/proc/$MASTER_PID/maps" > "$WORK/mod_ssl-maps.before"
echo "[mod_ssl] Sending graceful restart while shared mod_ssl is mapped (pid=$MASTER_PID)"
timeout --signal=TERM --kill-after=3s 10s \
  "$HTTPD" -f "$WORK/httpd.conf" -k graceful
wait_ready
MASTER_PID=$(cat "$PIDFILE")
cat "/proc/$MASTER_PID/maps" > "$WORK/mod_ssl-maps.after-graceful-1"
for _ in 1 2 3 4; do request_tls; done
request_rsa_tls
request_ecc_tls
echo "[mod_ssl] Replacing the ECC certificate while reusing its unchanged encrypted key"
sleep 1
rotation_serial=$((RANDOM + 1))
"$OPENSSL_CMD" req -new -x509 -days 1 -set_serial "$rotation_serial" \
  -subj "/CN=localhost/serialNumber=rotation-$rotation_serial" \
  -key "$WORK/server-ecc.key" -passin pass:audit-ecc-pass \
  -out "$WORK/server-ecc.next.crt" >/dev/null 2>&1
mv "$WORK/server-ecc.next.crt" "$WORK/server-ecc.crt"
ECC_EXPECTED_FP=$(certificate_fingerprint "$WORK/server-ecc.crt")
cat "$WORK/server-rsa.crt" "$WORK/server-ecc.crt" > "$WORK/server-ca.pem"
timeout --signal=TERM --kill-after=3s 10s \
  "$HTTPD" -f "$WORK/httpd.conf" -k graceful
wait_ready
MASTER_PID=$(cat "$PIDFILE")
cat "/proc/$MASTER_PID/maps" > "$WORK/mod_ssl-maps.after-graceful-2"
for _ in 1 2 3 4; do request_tls; done
request_rsa_tls
request_ecc_tls
if ! grep -q 'reusing existing RSA private key on restart' "$WORK/error.log"; then
  echo "ERROR: encrypted RSA key was not reused after graceful" >&2
  cat "$WORK/error.log" >&2
  exit 1
fi

PID_COUNT=$(sort -u "$WORK/access-pids.log" | wc -l | tr -d ' ')
if [ "$PID_COUNT" -lt 2 ]; then
  echo "ERROR: MaxRequestsPerChild did not produce multiple request worker PIDs" >&2
  cat "$WORK/access-pids.log" >&2
  exit 1
fi
if grep -qi 'segmentation fault\|signal 11' "$WORK/error.log"; then
  cat "$WORK/error.log" >&2
  exit 1
fi
if [[ ! -s "$WORK/forensic.log" ]]; then
  echo "ERROR: shared mod_log_forensic did not write records" >&2
  exit 1
fi
python - "$HTTP_PORT" <<'PY'
import sys, urllib2
port = sys.argv[1]
url = 'http://127.0.0.1:%s/balancer/index.html' % port
response = urllib2.urlopen(url, timeout=5)
body = response.read()
response.close()
assert 'MODSSL_DSO_RUNTIME_OK' in body
PY
python - "$HTTP_PORT" <<'PY'
import sys, urllib2
port = sys.argv[1]
auth = urllib2.HTTPDigestAuthHandler()
auth.add_password('testrealm', '127.0.0.1:%s' % port, 'testuser', 'secret')
opener = urllib2.build_opener(auth)
body = opener.open('http://127.0.0.1:%s/forensic.txt' % port, timeout=5).read()
assert 'Forensic log test' in body
PY
echo "[DSO] TLS survived graceful; shared Digest, balancer and forensic modules loaded; observed $PID_COUNT worker PIDs"
{
  printf 'httpd binary: %s\n' "$HTTPD"
  "$HTTPD" -V
  printf '\nOpenSSL CLI: %s\n' "$OPENSSL_CMD"
  "$OPENSSL_CMD" version
  printf '\nApache module list:\n%s\n' "$MODULE_LIST"
} > "$WORK/runtime-identity.txt" 2>&1
timeout --signal=TERM --kill-after=3s 10s \
  "$HTTPD" -f "$WORK/httpd.conf" -k stop
rm -f "$PIDFILE"
