#!/usr/bin/env python3
"""Live HTTP/TLS/Proxy/Auth/Filter test suite for sanitizer-instrumented httpd 2.2.22."""

import argparse
import concurrent.futures
import hashlib
import http.server
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


class MockHTTPBackend(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == "/sub-long":
            body = b"A" * (1200 * 1024)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/redirect-test":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:18081/target")
            self.send_header("Set-Cookie", "sid=abc; path=/; domain=127.0.0.1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"BACKEND_HTTP_OK"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length) if length > 0 else b""
        body = b"POST_ECHO:" + data
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def ajp_pkt(payload: bytes) -> bytes:
    return struct.pack(">HH", 0x4142, len(payload)) + payload


def ajp_str(s: bytes) -> bytes:
    return struct.pack(">H", len(s)) + s + b"\x00"


class MockAJPServer:
    def __init__(self, port: int):
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                self.sock.settimeout(0.5)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(2.0)
            hdr = conn.recv(4)
            if len(hdr) < 4:
                return
            _, plen = struct.unpack(">HH", hdr)
            data = b""
            while len(data) < plen:
                chunk = conn.recv(plen - len(data))
                if not chunk:
                    break
                data += chunk

            if b"/fuzz-trunc" in data:
                # Truncated SEND_HEADERS missing header count -> tests H-2
                payload = struct.pack(">BH", 0x04, 200) + ajp_str(b"OK")
                conn.sendall(ajp_pkt(payload))
                return
            if b"/fuzz-oob" in data:
                # Oversized string length in SEND_HEADERS -> tests H-1
                payload = struct.pack(">BH", 0x04, 200) + struct.pack(">H", 9999) + b"OK\x00"
                conn.sendall(ajp_pkt(payload))
                return
            if b"/fuzz-underflow" in data:
                # Valid SEND_HEADERS + 3-byte SEND_BODY_CHUNK (msg->len == 7 < 8) with len=65535
                p1 = struct.pack(">BH", 0x04, 200) + ajp_str(b"OK") + struct.pack(">H", 0)
                p2 = struct.pack(">BH", 0x03, 0xFFFF)
                conn.sendall(ajp_pkt(p1) + ajp_pkt(p2))
                return

            # Normal AJP13 response
            p1 = (
                struct.pack(">BH", 0x04, 200)
                + ajp_str(b"OK")
                + struct.pack(">H", 1)
                + struct.pack(">H", 0xA001)
                + ajp_str(b"text/plain")
            )
            body = b"AJP_OK"
            p2 = struct.pack(">BH", 0x03, len(body)) + body + b"\x00"
            p3 = struct.pack(">BB", 0x05, 1)
            conn.sendall(ajp_pkt(p1) + ajp_pkt(p2) + ajp_pkt(p3))
        except Exception:
            pass
        finally:
            conn.close()

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


def raw_http(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
        return b"".join(chunks)


def run_tests(prefix: str, use_valgrind: bool = False):
    work = tempfile.mkdtemp(prefix="httpd-san-test-")
    http_port = 18080
    https_port = 18443
    backend_port = 18081
    ajp_port = 18009

    backend_srv = http.server.ThreadingHTTPServer(("127.0.0.1", backend_port), MockHTTPBackend)
    threading.Thread(target=backend_srv.serve_forever, daemon=True).start()
    ajp_srv = MockAJPServer(ajp_port)

    httpd_proc = None
    try:
        for d in ("htdocs", "htdocs/basic", "htdocs/digest", "htdocs/sub", "htdocs/autoindex", "htdocs/dav", "cgi-bin", "logs", "ssl"):
            os.makedirs(os.path.join(work, d), exist_ok=True)

        with open(os.path.join(work, "htdocs/index.html"), "w") as f:
            f.write("HELLO_APACHE22_SAN\n" * 4)
        with open(os.path.join(work, "htdocs/ssl-expr"), "w") as f:
            f.write("SSL_EXPR_OK\n")
        with open(os.path.join(work, "htdocs/basic/index.html"), "w") as f:
            f.write("BASIC_OK\n")
        with open(os.path.join(work, "htdocs/digest/index.html"), "w") as f:
            f.write("DIGEST_OK\n")
        with open(os.path.join(work, "htdocs/sub/index.html"), "w") as f:
            f.write("foo bar baz\n")
        with open(os.path.join(work, "htdocs/ssi.shtml"), "w") as f:
            f.write('<!--#include virtual="/ssi-inc.html" -->\n')
        with open(os.path.join(work, "htdocs/ssi-inc.html"), "w") as f:
            f.write("SSI_INCLUDED_OK\n")
        with open(os.path.join(work, "htdocs/autoindex/page.html"), "w") as f:
            f.write("<html><head><title>Sample Title</title></head><body>x</body></html>\n")

        cgi_path = os.path.join(work, "cgi-bin/env.sh")
        with open(cgi_path, "w") as f:
            f.write("#!/bin/sh\necho 'Content-Type: text/plain'\necho ''\necho \"HTTP_PROXY=${HTTP_PROXY:-UNSET}\"\n")
        os.chmod(cgi_path, 0o755)

        # Generate self-signed cert
        cert = os.path.join(work, "ssl/server.crt")
        key = os.path.join(work, "ssl/server.key")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.chmod(key, 0o644)

        # Test CLI tools + password files
        htpasswd_bin = os.path.join(prefix, "bin/htpasswd")
        htdbm_bin = os.path.join(prefix, "bin/htdbm")
        subprocess.run([htpasswd_bin, "-cb", os.path.join(work, "basic.htpasswd"), "testuser", "testpass"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.path.exists(htdbm_bin):
            subprocess.run([htdbm_bin, "-cb", os.path.join(work, "users.dbm"), "testuser", "testpass"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(os.path.join(work, "basic.htpasswd"), 0o644)
        with open(os.path.join(work, "digest.htdigest"), "w") as f:
            ha1 = hashlib.md5(b"testuser:TestRealm:testpass").hexdigest()
            f.write(f"testuser:TestRealm:{ha1}\n")
        os.chmod(os.path.join(work, "digest.htdigest"), 0o644)

        with open(os.path.join(work, "mime.types"), "w") as f:
            f.write("text/html html htm shtml\ntext/plain txt\n")

        # Write httpd.conf
        conf_path = os.path.join(work, "httpd.conf")
        mods_dir = os.path.join(prefix, "modules")
        mod_lines = []
        for mod_so, mod_sym in [
            ("mod_authn_file.so", "authn_file_module"),
            ("mod_authz_user.so", "authz_user_module"),
            ("mod_authz_host.so", "authz_host_module"),
            ("mod_auth_basic.so", "auth_basic_module"),
            ("mod_auth_digest.so", "auth_digest_module"),
            ("mod_deflate.so", "deflate_module"),
            ("mod_substitute.so", "substitute_module"),
            ("mod_include.so", "include_module"),
            ("mod_filter.so", "filter_module"),
            ("mod_mime.so", "mime_module"),
            ("mod_dir.so", "dir_module"),
            ("mod_autoindex.so", "autoindex_module"),
            ("mod_alias.so", "alias_module"),
            ("mod_rewrite.so", "rewrite_module"),
            ("mod_headers.so", "headers_module"),
            ("mod_cgi.so", "cgi_module"),
            ("mod_proxy.so", "proxy_module"),
            ("mod_proxy_http.so", "proxy_http_module"),
            ("mod_proxy_ajp.so", "proxy_ajp_module"),
            ("mod_proxy_connect.so", "proxy_connect_module"),
            ("mod_proxy_scgi.so", "proxy_scgi_module"),
            ("mod_proxy_balancer.so", "proxy_balancer_module"),
            ("mod_ssl.so", "ssl_module"),
            ("mod_dav.so", "dav_module"),
            ("mod_dav_fs.so", "dav_fs_module"),
            ("mod_usertrack.so", "usertrack_module"),
            ("mod_unique_id.so", "unique_id_module"),
            ("mod_cache.so", "cache_module"),
            ("mod_mem_cache.so", "mem_cache_module"),
        ]:
            p = os.path.join(mods_dir, mod_so)
            if os.path.exists(p):
                mod_lines.append(f"LoadModule {mod_sym} {p}")

        long_ssl_str = "A" * 1800
        conf = f"""ServerRoot "{work}"
User www-data
Group www-data
PidFile "{work}/logs/httpd.pid"
LockFile "{work}/logs/accept.lock"
ErrorLog "{work}/logs/error.log"
LogLevel warn
Listen 127.0.0.1:{http_port}
Listen 127.0.0.1:{https_port}
ServerName localhost
TypesConfig "{work}/mime.types"
DocumentRoot "{work}/htdocs"
DirectoryIndex index.html
HttpProtocolOptions Strict

{chr(10).join(mod_lines)}

<IfModule mod_ssl.c>
    SSLRandomSeed startup builtin
    SSLRandomSeed connect builtin
    SSLSessionCache "shmcb:{work}/logs/ssl_scache(512000)"
    NameVirtualHost 127.0.0.1:{https_port}
    <VirtualHost 127.0.0.1:{https_port}>
        ServerName localhost
        DocumentRoot "{work}/htdocs"
        SSLEngine on
        SSLCertificateFile "{cert}"
        SSLCertificateKeyFile "{key}"
        <Location "/ssl-expr">
            SSLRequire %{{HTTP_USER_AGENT}} ne "{long_ssl_str}"
        </Location>
    </VirtualHost>
    <VirtualHost 127.0.0.1:{https_port}>
        ServerName mtls.local
        DocumentRoot "{work}/htdocs"
        SSLEngine on
        SSLCertificateFile "{cert}"
        SSLCertificateKeyFile "{key}"
        SSLCACertificateFile "{cert}"
        SSLVerifyClient require
    </VirtualHost>
</IfModule>

<Directory "{work}/htdocs/basic">
    AuthType Basic
    AuthName "BasicRealm"
    AuthUserFile "{work}/basic.htpasswd"
    Require valid-user
</Directory>

<Directory "{work}/htdocs/digest">
    AuthType Digest
    AuthName "TestRealm"
    AuthDigestDomain /digest/
    AuthDigestProvider file
    AuthUserFile "{work}/digest.htdigest"
    AuthDigestNcCheck On
    Require valid-user
</Directory>

<Directory "{work}/htdocs/sub">
    AddOutputFilterByType SUBSTITUTE text/html text/plain
    Substitute "s/foo/bar/"
    Substitute "s/a*/x/"
</Directory>

<Directory "{work}/htdocs/autoindex">
    Options +Indexes
    IndexOptions FancyIndexing ScanHTMLTitles
</Directory>

<LocationMatch "^/redos/(a+)+$">
    Order allow,deny
    Allow from all
</LocationMatch>

<Directory "{work}/htdocs">
    Options +Includes
    AddType text/html .shtml
    AddOutputFilter INCLUDES .shtml
</Directory>

<Directory "{work}/htdocs/dav">
    DAV On
</Directory>
DAVLockDB "{work}/logs/davlock"

ScriptAlias /cgi-bin/ "{work}/cgi-bin/"
<Directory "{work}/cgi-bin">
    AllowOverride None
    Options +ExecCGI
</Directory>

RewriteEngine On
RewriteRule ^/rw-ok$ /index.html [L]

ProxyPass /proxy-http/ http://127.0.0.1:{backend_port}/
ProxyPassReverse /proxy-http/ http://127.0.0.1:{backend_port}/
ProxyPass /ajp/ ajp://127.0.0.1:{ajp_port}/
<Location "/proxy-http/sub-long">
    AddOutputFilterByType SUBSTITUTE text/plain
    Substitute "s/A/B/"
</Location>
<IfModule mod_proxy_connect.c>
    ProxyRequests On
    AllowCONNECT 443
    <Proxy "*">
        Order deny,allow
        Deny from all
        Allow from 127.0.0.1
    </Proxy>
</IfModule>
<IfModule mod_deflate.c>
    AddOutputFilterByType DEFLATE text/html text/plain
</IfModule>

<IfModule mod_mem_cache.c>
    CacheEnable mem /sub/
    MCacheSize 1024
    MCacheMaxObjectCount 100
    MCacheMaxObjectSize 65536
</IfModule>

<IfModule mod_usertrack.c>
    CookieTracking on
</IfModule>
"""
        os.chmod(work, 0o777)
        for sub in ("logs", "htdocs/dav"):
            os.chmod(os.path.join(work, sub), 0o777)
        with open(conf_path, "w") as f:
            f.write(conf)

        tsan_supp = os.path.join(work, "tsan.supp")
        with open(tsan_supp, "w") as f:
            f.write(
                "race:ap_update_child_status_from_indexes\n"
                "race:ap_queue_info_set_idle\n"
                "race:ap_push_pool\n"
                "race:ap_pop_pool\n"
                "race:cached_explode\n"
                "race:listener_thread\n"
                "race:requests_this_child\n"
                "race:signal_threads\n"
            )
        lsan_supp = os.path.join(work, "lsan.supp")
        with open(lsan_supp, "w") as f:
            f.write("leak:ssl_asn1_table_set\n")
        valgrind_supp = os.path.join(work, "valgrind.supp")
        with open(valgrind_supp, "w") as f:
            f.write(
                "{\n"
                "   openssl_rand_drbg_stack_entropy_cond\n"
                "   Memcheck:Cond\n"
                "   ...\n"
                "   fun:RAND_DRBG_*\n"
                "}\n"
                "{\n"
                "   openssl_rand_drbg_stack_entropy_val8\n"
                "   Memcheck:Value8\n"
                "   ...\n"
                "   fun:RAND_DRBG_*\n"
                "}\n"
            )

        httpd_bin = os.path.join(prefix, "bin/httpd")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["LSAN_OPTIONS"] = f"suppressions={lsan_supp}"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        env["TSAN_OPTIONS"] = f"halt_on_error=1:second_deadlock_stack=1:report_thread_leaks=0:suppressions={tsan_supp}"

        env_t = env.copy()
        env_t["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1"
        subprocess.run([httpd_bin, "-t", "-f", conf_path], env=env_t, check=True)
        cmd = [httpd_bin, "-f", conf_path, "-DFOREGROUND"]
        if use_valgrind:
            cmd = [
                "valgrind",
                "--tool=memcheck",
                "--track-origins=yes",
                "--error-exitcode=1",
                "--child-silent-after-fork=yes",
                f"--suppressions={valgrind_supp}",
            ] + cmd
        httpd_proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )

        # Wait for HTTP port
        for _ in range(80 if use_valgrind else 30):
            try:
                with socket.create_connection(("127.0.0.1", http_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.25 if use_valgrind else 0.1)

        # 1. Core HTTP, pipelining, smuggling checks
        r = raw_http(http_port, b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nX: 1\r\n\r\nGET /rw-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in r and b"HELLO_APACHE22_SAN" in r, f"Pipeline failed: {r[:200]}"

        r_plus = raw_http(http_port, b"POST /index.html HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\nConnection: close\r\n\r\nhello")
        assert b"400 Bad Request" in r_plus, f"CL +5 not rejected: {r_plus[:120]}"

        r_te = raw_http(http_port, b"POST /index.html HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: bogus\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        assert b"400 Bad Request" in r_te, f"Unknown TE+CL not rejected: {r_te[:120]}"

        r_h10_te = raw_http(http_port, b"GET /ajp/hello HTTP/1.0\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n")
        assert b"400 Bad Request" in r_h10_te, f"HTTP/1.0 TE not rejected: {r_h10_te[:120]}"

        r_dup_cl = raw_http(http_port, b"POST /index.html HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        assert b"400 Bad Request" in r_dup_cl, f"Duplicate CL not rejected: {r_dup_cl[:120]}"

        r_conn = raw_http(http_port, b"CONNECT 127.0.0.1:22 HTTP/1.0\r\nHost: 127.0.0.1:22\r\n\r\n")
        assert b"403 Forbidden" in r_conn, f"CONNECT disallowed port not 403: {r_conn[:120]}"

        r_deflate = raw_http(http_port, b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in r_deflate and b"Content-Encoding: gzip" in r_deflate, f"mod_deflate failed: {r_deflate[:200]}"

        r_range = raw_http(http_port, b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-5,3-10\r\nConnection: close\r\n\r\n")
        assert b"206 Partial Content" in r_range, f"Range failed: {r_range[:120]}"

        # 2. HTTPS / TLS + concurrent ab
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(f"https://127.0.0.1:{https_port}/index.html", context=ctx) as resp:
            assert resp.status == 200 and b"HELLO_APACHE22_SAN" in resp.read()
        with urllib.request.urlopen(f"https://127.0.0.1:{https_port}/ssl-expr", context=ctx) as resp:
            assert resp.status == 200 and b"SSL_EXPR_OK" in resp.read()

        # Cross-vhost mTLS check on fresh non-resumed keep-alive connection (H-01)
        with socket.create_connection(("127.0.0.1", https_port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
                tls_sock.sendall(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
                r1 = tls_sock.recv(4096)
                assert b"200 OK" in r1, f"First TLS vhost request failed: {r1[:120]}"
                tls_sock.sendall(b"GET /index.html HTTP/1.1\r\nHost: mtls.local\r\nConnection: close\r\n\r\n")
                try:
                    r2 = tls_sock.recv(4096)
                    assert b"200 OK" not in r2, f"Cross-vhost mTLS bypass: {r2[:120]}"
                except (ssl.SSLError, OSError):
                    pass

        ab_bin = os.path.join(prefix, "bin/ab")
        if os.path.exists(ab_bin):
            subprocess.run([ab_bin, "-n", "100", "-c", "10", f"https://127.0.0.1:{https_port}/index.html"],
                           env=env_t, check=True, stdout=subprocess.DEVNULL)
            subprocess.run([ab_bin, "-n", "5", "-c", "1", "-f", "TLS1.2", f"https://127.0.0.1:{https_port}/index.html"],
                           env=env_t, check=True, stdout=subprocess.DEVNULL)

        # 3. Basic & Digest Auth (including replay block & concurrency)
        import base64
        b_auth = base64.b64encode(b"testuser:testpass").decode()
        req = urllib.request.Request(f"http://127.0.0.1:{http_port}/basic/", headers={"Authorization": f"Basic {b_auth}"})
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200

        try:
            urllib.request.urlopen(f"http://127.0.0.1:{http_port}/digest/")
            raise AssertionError("Expected 401")
        except urllib.error.HTTPError as e:
            hdr = e.headers.get("WWW-Authenticate", "")
        nonce = re.search(r'nonce="([^"]+)"', hdr).group(1)
        opaque = re.search(r'opaque="([^"]+)"', hdr).group(1)
        ha1 = hashlib.md5(b"testuser:TestRealm:testpass").hexdigest()
        ha2 = hashlib.md5(b"GET:/digest/").hexdigest()

        def do_digest(nc_str):
            resp_h = hashlib.md5(f"{ha1}:{nonce}:{nc_str}:0a4f113b:auth:{ha2}".encode()).hexdigest()
            ah = f'Digest username="testuser", realm="TestRealm", nonce="{nonce}", uri="/digest/", qop=auth, nc={nc_str}, cnonce="0a4f113b", response="{resp_h}", opaque="{opaque}"'
            rq = urllib.request.Request(f"http://127.0.0.1:{http_port}/digest/", headers={"Authorization": ah})
            return urllib.request.urlopen(rq).status

        assert do_digest("00000001") == 200
        try:
            do_digest("00000001")
            raise AssertionError("Replay should be blocked with 401")
        except urllib.error.HTTPError as e:
            assert e.code == 401

        for i in range(2, 6):
            assert do_digest(f"{i:08x}") == 200

        def do_fresh_digest(_idx):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{http_port}/digest/")
                raise AssertionError("Expected 401")
            except urllib.error.HTTPError as e:
                h = e.headers.get("WWW-Authenticate", "")
            n = re.search(r'nonce="([^"]+)"', h).group(1)
            op = re.search(r'opaque="([^"]+)"', h).group(1)
            rh = hashlib.md5(f"{ha1}:{n}:00000001:0a4f113b:auth:{ha2}".encode()).hexdigest()
            ah = f'Digest username="testuser", realm="TestRealm", nonce="{n}", uri="/digest/", qop=auth, nc=00000001, cnonce="0a4f113b", response="{rh}", opaque="{op}"'
            rq = urllib.request.Request(f"http://127.0.0.1:{http_port}/digest/", headers={"Authorization": ah})
            return urllib.request.urlopen(rq).status

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(do_fresh_digest, i) for i in range(8)]
            for ft in futs:
                assert ft.result() == 200

        # 4. Proxy HTTP + AJP + AJP fuzzer
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/proxy-http/hello") as resp:
            assert resp.read() == b"BACKEND_HTTP_OK"
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/ajp/hello") as resp:
            assert resp.read() == b"AJP_OK"
        for bad_ajp in ("/ajp/fuzz-trunc", "/ajp/fuzz-oob", "/ajp/fuzz-underflow"):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{http_port}{bad_ajp}") as resp:
                    body = resp.read()
                    assert len(body) < 1024, f"Unexpected large body on {bad_ajp}: {len(body)}"
            except (urllib.error.HTTPError, http.client.HTTPException, OSError):
                pass

        # 5. Substitute, Autoindex, SSI, CGI HTTPoxy, DAV
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/sub/") as resp:
            assert resp.status == 200
        for _ in range(2):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/proxy-http/sub-long", timeout=5) as resp:
                    _ = resp.read()
            except (urllib.error.HTTPError, http.client.HTTPException, OSError):
                pass
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/sub/") as resp:
            assert resp.status == 200
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/autoindex/") as resp:
            assert b"Sample Title" in resp.read()
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/ssi.shtml") as resp:
            assert b"SSI_INCLUDED_OK" in resp.read()
        cgi_req = urllib.request.Request(f"http://127.0.0.1:{http_port}/cgi-bin/env.sh", headers={"Proxy": "http://evil:8080/"})
        with urllib.request.urlopen(cgi_req) as resp:
            assert b"HTTP_PROXY=UNSET" in resp.read()

        dav_r = raw_http(http_port, b"OPTIONS /dav/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in dav_r
        dav_pf = raw_http(http_port, b"PROPFIND /dav/ HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        assert b"207 Multi-Status" in dav_pf, f"DAV PROPFIND failed: {dav_pf[:160]}"
        dav_lock_body = (
            b'<?xml version="1.0" encoding="utf-8" ?>'
            b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
            b'<D:locktype><D:write/></D:locktype><D:owner>san</D:owner></D:lockinfo>'
        )
        dav_lock = raw_http(
            http_port,
            f"LOCK /dav/locktest.txt HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/xml\r\nContent-Length: {len(dav_lock_body)}\r\nConnection: close\r\n\r\n".encode()
            + dav_lock_body,
        )
        assert b"200 OK" in dav_lock or b"201 Created" in dav_lock, f"DAV LOCK failed: {dav_lock[:160]}"

        # 6. PCRE ReDoS limit check (ap_regexec must bail out quickly, not hang/crash)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/redos/" + ("a" * 30) + "!", timeout=5) as resp:
                assert resp.status in (200, 404)
        except urllib.error.HTTPError as e:
            assert e.code in (403, 404, 500)

        # 7. htcacheclean CVE-2026-130902 check (must refuse root without -u, succeed with -u www-data)
        htcc = os.path.join(prefix, "bin", "htcacheclean")
        if not os.path.exists(htcc):
            htcc = os.path.join(prefix, "sbin", "htcacheclean")
        if os.path.exists(htcc) and os.geteuid() == 0:
            htcc_env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:halt_on_error=1"}
            r_root = subprocess.run([htcc, "-p", work, "-l", "10M"], capture_output=True, env=htcc_env)
            assert r_root.returncode != 0, "htcacheclean should refuse running as root without -u"
            r_user = subprocess.run([htcc, "-p", work, "-l", "10M", "-u", "www-data", "-D"], capture_output=True, env=htcc_env)
            assert r_user.returncode == 0, f"htcacheclean -u www-data failed: {r_user.stderr}"

        # Clean stop -> triggers LeakSanitizer / Valgrind summary on foreground process exit
        httpd_proc.terminate()
        try:
            _, stderr_out = httpd_proc.communicate(timeout=20 if use_valgrind else 10)
        except subprocess.TimeoutExpired:
            httpd_proc.kill()
            _, stderr_out = httpd_proc.communicate()

        err_log = open(os.path.join(work, "logs/error.log"), errors="replace").read()
        combined = err_log + "\n" + stderr_out.decode(errors="replace")
        for marker in ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer", "runtime error:", "WARNING: ThreadSanitizer", "Invalid read", "Invalid write", "Conditional jump or move depends on uninitialised value"):
            if marker in combined:
                print(combined)
                raise AssertionError(f"Sanitizer error detected: {marker}")
        if use_valgrind and httpd_proc.returncode not in (0, -15):
            print(combined)
            raise AssertionError(f"Valgrind exited with code {httpd_proc.returncode}")

        print(f"ALL_SANITIZER_TESTS_PASSED ({prefix})")
    except Exception:
        err_p = os.path.join(work, "logs/error.log")
        if os.path.exists(err_p):
            print("=== HTTPD ERROR_LOG ===")
            print(open(err_p, errors="replace").read()[-4000:])
        if httpd_proc:
            httpd_proc.terminate()
            try:
                _, se = httpd_proc.communicate(timeout=3)
                print("=== HTTPD STDERR ===")
                print(se.decode(errors="replace")[-4000:])
            except Exception:
                pass
        raise
    finally:
        if httpd_proc and httpd_proc.poll() is None:
            httpd_proc.kill()
        ajp_srv.stop()
        backend_srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--valgrind", action="store_true")
    args = ap.parse_args()
    run_tests(args.prefix, use_valgrind=args.valgrind)
