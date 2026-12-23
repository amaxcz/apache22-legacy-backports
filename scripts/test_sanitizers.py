#!/usr/bin/env python3
"""Live HTTP/TLS/Proxy/Auth/Filter test suite for sanitizer-instrumented httpd 2.2.22."""

import argparse
import concurrent.futures
import glob
import hashlib
import http.server
import os
import pwd
import re
import random
import resource
import shutil
import signal
import socket
import ssl
import stat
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
            # mod_substitute applies the expression once per line. Keep the
            # payload large while giving every replacement its own line.
            body = b"A\n" * (600 * 1024)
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
            if b"/fuzz-nullstring" in data:
                # AJP 0xFFFF NULL-string sentinel with no following bytes.
                payload = struct.pack(">BH", 0x04, 200) + struct.pack(">H", 0xFFFF)
                conn.sendall(ajp_pkt(payload))
                return
            if b"/fuzz-empty-frame" in data:
                # Valid AJP magic with a zero-length payload: no message type byte.
                conn.sendall(ajp_pkt(b""))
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


def raw_http(port: int, payload: bytes, host: str = "127.0.0.1") -> bytes:
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
        return b"".join(chunks)


def test_relative_crldp_bound(work, openssl_bin, env=None):
    if not os.path.isfile(openssl_bin):
        raise AssertionError(f"patched OpenSSL CLI not found: {openssl_bin}")

    directory = os.path.join(work, "crldp")
    os.makedirs(os.path.join(directory, "newcerts"))
    open(os.path.join(directory, "index.txt"), "w").close()
    for name in ("serial", "crlnumber"):
        with open(os.path.join(directory, name), "w") as f:
            f.write("1000\n")
    dp_names = [f"crldp{i}" for i in range(17)]
    config = f"""[ ca ]
default_ca = CA_default
[ CA_default ]
dir = {directory}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/ca.pem
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 1
default_crl_days = 1
unique_subject = no
email_in_dn = no
rand_serial = no
policy = policy_any
[ policy_any ]
commonName = supplied
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = Audit CRLDP CA
[ leaf_ext16 ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
crlDistributionPoints = {','.join(dp_names[:16])}
[ leaf_ext17 ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
crlDistributionPoints = {','.join(dp_names)}
[ relative ]
CN = Relative Entry
"""
    for dp_name in dp_names:
        config += f"[{dp_name}]\nrelativename = relative\n"
    config_path = os.path.join(directory, "ca.cnf")
    with open(config_path, "w") as f:
        f.write(config)

    def openssl(*args):
        result = subprocess.run([openssl_bin, *args], cwd=directory, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        if result.returncode:
            command = " ".join([openssl_bin, *args])
            raise RuntimeError(
                f"OpenSSL command failed with exit status {result.returncode}: {command}\n"
                f"{result.stdout.strip()}"
            )

    openssl("req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "2",
            "-keyout", "ca.key", "-out", "ca.pem", "-config", config_path)
    for count in (16, 17):
        openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-keyout", f"leaf{count}.key",
                "-out", f"leaf{count}.csr", "-subj", f"/CN=audit-leaf-{count}")
        openssl("ca", "-batch", "-config", config_path, "-extensions", f"leaf_ext{count}",
                "-in", f"leaf{count}.csr", "-out", f"leaf{count}.pem")
    openssl("ca", "-batch", "-config", config_path, "-gencrl", "-out", "ca.crl")

    verify = [openssl_bin, "verify", "-crl_check", "-CAfile", os.path.join(directory, "ca.pem"),
              "-CRLfile", os.path.join(directory, "ca.crl"), os.path.join(directory, "leaf16.pem")]
    measure = (
        "import resource,subprocess,sys,time; t=time.time(); "
        "r=subprocess.call(sys.argv[1:]); "
        "print('CRLDP_16_VERIFY elapsed_seconds=%.3f child_peak_rss_kb=%d' % "
        "(time.time()-t, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)); "
        "sys.exit(r)"
    )
    measured = subprocess.run([sys.executable, "-c", measure, *verify],
                              capture_output=True, text=True, env=env)
    assert measured.returncode == 0, f"16 relative CRLDP verification failed: {measured.stderr}"
    print(measured.stdout.strip())
    over_limit = subprocess.run(
        [openssl_bin, "verify", "-crl_check", "-CAfile", "ca.pem", "-CRLfile", "ca.crl", "leaf17.pem"],
        cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    assert_expected_failure(over_limit, "OpenSSL accepted more than 16 relative CRL distribution points")


def assert_expected_failure(result, description):
    if result.returncode <= 0:
        output = getattr(result, "stderr", b"")
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        raise AssertionError(
            f"{description} did not fail with a normal nonzero exit "
            f"(returncode={result.returncode}): {output[-2000:]}"
        )
    output = "\n".join(
        item.decode(errors="replace") if isinstance(item, bytes) else (item or "")
        for item in (getattr(result, "stdout", b""), getattr(result, "stderr", b""))
    )
    for marker in ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer",
                   "runtime error:", "WARNING: ThreadSanitizer"):
        if marker in output:
            raise AssertionError(f"{description} triggered {marker}: {output[-2000:]}")


def run_tests(prefix: str, use_valgrind: bool = False, mpm: str = "prefork",
              session_cache: str = "dbm", openssl_bin: str = "/opt/san-static/openssl/bin/openssl",
              valgrind_log_dir: str = "", profile_tool: str = "",
              profile_output_dir: str = "", itk_same_user: bool = False):
    if use_valgrind and profile_tool:
        raise ValueError("Memcheck and allocation profiling must be separate runs")
    if profile_tool not in ("", "massif", "heaptrack"):
        raise ValueError(f"unsupported profile tool: {profile_tool}")
    if session_cache not in ("dbm", "shmcb"):
        raise ValueError(f"unsupported session cache: {session_cache}")
    if itk_same_user and mpm != "itk":
        raise ValueError("--itk-same-user is valid only with --mpm itk")
    session_cache_size = "(512000)" if session_cache == "shmcb" else ""
    slow_run = use_valgrind or bool(profile_tool)
    session_cache_timeout = 10 if slow_run else 1
    work = tempfile.mkdtemp(prefix="httpd-san-test-")
    cli_env = os.environ.copy()
    cli_env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1:halt_on_error=1")
    cli_env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
    cli_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")
    www_data = pwd.getpwnam("www-data")
    print(f"[setup] MPM={mpm}; session_cache={session_cache}; valgrind={use_valgrind}; profile={profile_tool or 'off'}", flush=True)
    vg_dir = os.path.abspath(valgrind_log_dir) if valgrind_log_dir else os.path.join(work, "valgrind-logs")
    profile_dir = os.path.abspath(profile_output_dir) if profile_output_dir else os.path.join(work, "profiles")
    if use_valgrind or profile_tool:
        output_dir = vg_dir if use_valgrind else profile_dir
        if os.path.lexists(output_dir):
            output_stat = os.stat(output_dir, follow_symlinks=False)
            if not stat.S_ISDIR(output_stat.st_mode) or output_stat.st_uid not in (
                    os.geteuid(), www_data.pw_uid):
                raise ValueError(
                    f"profiler output directory must be owned by this user or www-data: {output_dir}"
                )
            if output_stat.st_mode & 0o077:
                raise ValueError(
                    f"profiler output directory must not be accessible to group/other: {output_dir}"
                )
        else:
            os.makedirs(output_dir, mode=0o700)
        # Prefork workers drop to www-data before the profilers write their
        # per-process reports. Keep the directory private while giving that
        # account ownership; root can still read and upload the artifacts.
        if os.geteuid() == 0:
            os.chown(output_dir, www_data.pw_uid, www_data.pw_gid)
    http_port = 18080
    https_port = 18443
    backend_port = 18081
    unsafe_http_port = 18083
    ajp_port = 18009

    backend_srv = http.server.ThreadingHTTPServer(("127.0.0.1", backend_port), MockHTTPBackend)
    threading.Thread(target=backend_srv.serve_forever, daemon=True).start()
    ajp_srv = MockAJPServer(ajp_port)

    httpd_proc = None
    try:
        for d in ("htdocs", "htdocs/.web", "htdocs/basic", "htdocs/digest", "htdocs/digest-unlimited", "htdocs/digest-zero", "htdocs/sub", "htdocs/sub-chain", "htdocs/sub-anchors", "htdocs/autoindex", "htdocs/negotiation", "htdocs/dav", "htdocs/disk", "cache-disk", "htdocs/regex-denied", "htdocs/alias-denied", "cgi-bin", "logs", "ssl"):
            os.makedirs(os.path.join(work, d), exist_ok=True)

        print("[setup] exercising patched OpenSSL CRL distribution point bounds", flush=True)
        test_relative_crldp_bound(work, openssl_bin, cli_env)

        regex_error_name = "a" * 100 + "!"
        for directory in ("regex-denied", "alias-denied"):
            with open(os.path.join(work, "htdocs", directory, regex_error_name), "w") as f:
                f.write("REGEX_FALLBACK_MUST_NOT_BE_SERVED")

        with open(os.path.join(work, "htdocs/index.html"), "w") as f:
            f.write("HELLO_APACHE22_SAN\n" * 4)
        with open(os.path.join(work, "htdocs/dav/copy-source.txt"), "w") as f:
            f.write("DAV_COPY_SOURCE\n")
        with open(os.path.join(work, "htdocs/meta-status.txt"), "w") as f:
            f.write("META_STATUS_TEST\n")
        with open(os.path.join(work, "htdocs/header-redos.txt"), "w") as f:
            f.write("HEADER_REDOS_BODY_MUST_NOT_LEAK\n")
        with open(os.path.join(work, "htdocs/.web/meta-status.txt.meta"), "w") as f:
            f.write("Status 200garbage\n")
        ratio_rng = random.Random(20261215)
        ratio_body = "".join(chr(ratio_rng.randrange(32, 127)) for _ in range(32768))
        with open(os.path.join(work, "htdocs/deflate.txt"), "w") as f:
            f.write(ratio_body)
        with open(os.path.join(work, "htdocs/filter-int.bin"), "wb") as f:
            f.write(ratio_body.encode("ascii"))
        with open(os.path.join(work, "htdocs/ssl-expr"), "w") as f:
            f.write("SSL_EXPR_OK\n")
        with open(os.path.join(work, "htdocs/disk/index.html"), "w") as f:
            f.write("DISK_CACHE_OK\n")
        with open(os.path.join(work, "htdocs/disk/max-age-overflow"), "w") as f:
            f.write("MAX_AGE_OVERFLOW_OK\n")
        with open(os.path.join(work, "htdocs/basic/index.html"), "w") as f:
            f.write("BASIC_OK\n")
        with open(os.path.join(work, "htdocs/digest/index.html"), "w") as f:
            f.write("DIGEST_OK\n")
        with open(os.path.join(work, "htdocs/digest-unlimited/index.html"), "w") as f:
            f.write("DIGEST_UNLIMITED_OK\n")
        with open(os.path.join(work, "htdocs/digest-zero/index.html"), "w") as f:
            f.write("DIGEST_ZERO_OK\n")
        with open(os.path.join(work, "htdocs/sub/index.html"), "w") as f:
            f.write("foo bar baz\n")
        with open(os.path.join(work, "htdocs/sub-chain/chain.txt"), "w") as f:
            f.write("alpha sample " * 2048 + "\n")
        with open(os.path.join(work, "htdocs/negotiation/mv.txt.en"), "w") as f:
            f.write("MULTIVIEWS_EN_OK\n")
        with open(os.path.join(work, "htdocs/negotiation/map.txt.en"), "w") as f:
            f.write("TYPEMAP_EN_OK\n")
        with open(os.path.join(work, "htdocs/negotiation/map.var"), "w") as f:
            f.write("URI: map.txt.en\nContent-type: text/plain\nContent-language: en\n\n")
        with open(os.path.join(work, "htdocs/negotiation/denied.var"), "w") as f:
            f.write("URI: map.txt.en\nContent-type: text/plain\nContent-language: en\n\n")

        with open(os.path.join(work, "htdocs/sub-anchors/value.txt"), "w") as f:
            f.write("alpha alpha")

        with open(os.path.join(work, "htdocs/ssi.shtml"), "w") as f:
            f.write('<!--#include virtual="/ssi-inc.html" -->\n')
        with open(os.path.join(work, "htdocs/ssi-cgi.shtml"), "w") as f:
            f.write('<!--#exec cgi="/cgi-bin/ssi-marker.sh" -->\n')
        with open(os.path.join(work, "htdocs/ssi-inc.html"), "w") as f:
            f.write("SSI_INCLUDED_OK\n")
        with open(os.path.join(work, "htdocs/ssi-child.shtml"), "w") as f:
            f.write('<!--#set var="SSI_NESTED_VALUE" value="survives" -->child\n')
        with open(os.path.join(work, "htdocs/ssi-parent.shtml"), "w") as f:
            f.write('<!--#include virtual="/ssi-child.shtml" -->'
                    '<!--#echo var="SSI_NESTED_VALUE" -->\n')
        with open(os.path.join(work, "htdocs/ssi-loop.shtml"), "w") as f:
            f.write('<!--#include virtual="/ssi-loop.shtml" -->\n')
        with open(os.path.join(work, "htdocs/autoindex/page.html"), "w") as f:
            f.write("<html><head><title>Sample Title</title></head><body>x</body></html>\n")

        post_empty = os.path.join(work, "post-empty")
        open(post_empty, "wb").close()
        post_body = os.path.join(work, "post-body")
        with open(post_body, "wb") as f:
            f.write(b"sanitizer POST payload\n")
        post_missing = os.path.join(work, "post-does-not-exist")
        post_directory = os.path.join(work, "post-directory")
        os.makedirs(post_directory)

        cgi_path = os.path.join(work, "cgi-bin/env.sh")
        with open(cgi_path, "w") as f:
            f.write("#!/bin/sh\necho 'Content-Type: text/plain'\nif [ -n \"${HTTP_X_AUDIT_REDOS:-}\" ]; then echo \"X-Audit-ReDoS: ${HTTP_X_AUDIT_REDOS}\"; fi\necho ''\necho \"HTTP_PROXY=${HTTP_PROXY:-UNSET}\"\necho \"REMOTE_ADDR=${REMOTE_ADDR:-UNSET}\"\necho \"REMOTE_UID=$(id -u)\"\n")
        os.chmod(cgi_path, 0o755)
        ssi_cgi_path = os.path.join(work, "cgi-bin/ssi-marker.sh")
        with open(ssi_cgi_path, "w") as f:
            f.write("#!/bin/sh\necho 'Content-Type: text/plain'\necho ''\necho SSI_CGI_EXECUTED\n")
        os.chmod(ssi_cgi_path, 0o755)

        rewrite_map_path = os.path.join(work, "rewrite-map.py")
        rewrite_expand = "%{HTTP:X-Audit-Long}" * 140
        with open(rewrite_map_path, "w") as f:
            f.write(
                "import sys\n"
                "for line in sys.stdin:\n"
                "    key = line.rstrip('\\r\\n')\n"
                "    if key == 'oversize':\n"
                "        sys.stdout.write('x' * (1024 * 1024 + 1) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif key == 'closein':\n"
                "        print('/index.html', flush=True)\n"
                "        import os, time\n"
                "        os.close(0)\n"
                "        time.sleep(30)\n"
                "    elif key == 'exit':\n"
                "        sys.exit(0)\n"
                "    else:\n"
                "        print('/index.html', flush=True)\n"
            )
        os.chmod(rewrite_map_path, 0o755)
        random_map_path = os.path.join(work, "rewrite-random-map.txt")
        with open(random_map_path, "w") as f:
            f.write("key /index.html|/index.html|/index.html\n")

        with open(os.path.join(work, "htdocs/coordinates.map"), "w") as f:
            f.write("rect /index.html 5e-1,5e-1 1.05e1,1.05e1\n")
        with open(os.path.join(work, "htdocs/coordinates-max.map"), "w") as f:
            square = ["1,1", "10,1", "10,10", "1,10"] * 25
            f.write("poly /index.html " + " ".join(square) + "\n")

        # Generate self-signed cert
        cert = os.path.join(work, "ssl/server.crt")
        key = os.path.join(work, "ssl/server.key")
        subprocess.run(
            [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
             "-addext", "extendedKeyUsage=serverAuth"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=cli_env,
        )
        if os.geteuid() == 0:
            os.chown(key, 0, www_data.pw_gid)
            os.chmod(key, 0o640)
        else:
            os.chmod(key, 0o600)

        # Test CLI tools + password files
        htpasswd_bin = os.path.join(prefix, "bin/htpasswd")
        htdbm_bin = os.path.join(prefix, "bin/htdbm")
        htpasswd_res = subprocess.run(
            [htpasswd_bin, "-cb", os.path.join(work, "basic.htpasswd"), "testuser", "testpass"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cli_env)
        if htpasswd_res.returncode != 0:
            sys.stderr.write(htpasswd_res.stderr.decode("utf-8", "replace"))
            htpasswd_res.check_returncode()
        update_file = os.path.join(work, "update.htpasswd")
        subprocess.run([htpasswd_bin, "-cb", update_file, "updateuser", "oldpass"],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cli_env)
        os.chmod(update_file, 0o640)
        subprocess.run([htpasswd_bin, "-b", update_file, "updateuser", "newpass"],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cli_env)
        assert os.stat(update_file).st_mode & 0o7777 == 0o640, "htpasswd update changed file mode"
        htdigest_bin = os.path.join(prefix, "bin/htdigest")
        for mode in (0o600, 0o640):
            mode_file = os.path.join(work, "mode-%04o.htdigest" % mode)
            with open(mode_file, "w") as f:
                f.write("testuser:TestRealm:0123456789abcdef0123456789abcdef\n")
            os.chmod(mode_file, mode)
            htdigest_update = subprocess.run(
                [htdigest_bin, mode_file, "TestRealm", "testuser"],
                input=b"newpass\nnewpass\n", stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=10, env=cli_env,
            )
            assert htdigest_update.returncode == 0, (
                f"htdigest failed to update a mode-{mode:04o} file: "
                f"{htdigest_update.stderr.decode(errors='replace')}"
            )
            assert os.stat(mode_file).st_mode & 0o7777 == mode, (
                f"htdigest changed mode {mode:04o} while updating the file"
            )
            with open(mode_file, "r") as f:
                assert "testuser:TestRealm:" in f.read()
        symlink_file = os.path.join(work, "linked.htpasswd")
        os.symlink(update_file, symlink_file)
        before_link_target = open(update_file, "rb").read()
        link_update = subprocess.run([htpasswd_bin, "-b", symlink_file, "updateuser", "badpass"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cli_env)
        assert_expected_failure(link_update, "htpasswd should refuse symlink database paths")
        assert open(update_file, "rb").read() == before_link_target, "htpasswd changed symlink target"
        if os.path.exists(htdbm_bin):
            subprocess.run([htdbm_bin, "-cb", os.path.join(work, "users.dbm"), "testuser", "testpass"],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cli_env)
            for bad_args in (("-l", "-n"), ("-x", "-n", "testuser")):
                bad_htdbm = subprocess.run(
                    [htdbm_bin, *bad_args], stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE, timeout=5, env=cli_env,
                )
                assert_expected_failure(
                    bad_htdbm, f"htdbm incompatible no-file command {bad_args!r}"
                )

        htdigest_path = os.path.join(work, "failure.htdigest")
        htdigest_bytes = (
            b"first:TestRealm:0123456789abcdef0123456789abcdef\n"
            b"second:TestRealm:fedcba9876543210fedcba9876543210\n"
        )
        with open(htdigest_path, "wb") as f:
            f.write(htdigest_bytes)

        def deny_file_growth():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))

        htdigest_failure = subprocess.run(
            [htdigest_bin, htdigest_path, "TestRealm", "missing"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=deny_file_growth, env=cli_env,
        )
        assert_expected_failure(htdigest_failure, "htdigest accepted a failed temporary-file write")
        with open(htdigest_path, "rb") as f:
            assert f.read() == htdigest_bytes, "htdigest changed source after a temporary-file write failure"
        assert not any(name.startswith("failure.htdigest.tmp.") for name in os.listdir(work)), (
            "htdigest left a temporary password file after a write failure"
        )

        logresolve_bin = os.path.join(prefix, "bin/logresolve")
        logresolve_run = subprocess.run(
            [logresolve_bin], input=b'127.0.0.1 - - [13/Dec/2026:00:00:00 +0000] "GET / HTTP/1.0" 200 1\n',
            capture_output=True, check=True, env=cli_env,
        )
        assert b"localhost" in logresolve_run.stdout, "logresolve failed to resolve localhost"
        basic_password_file = os.path.join(work, "basic.htpasswd")
        if os.geteuid() == 0:
            os.chown(basic_password_file, 0, www_data.pw_gid)
            os.chmod(basic_password_file, 0o640)
        else:
            os.chmod(basic_password_file, 0o600)
        with open(os.path.join(work, "digest.htdigest"), "w") as f:
            ha1 = hashlib.md5(b"testuser:TestRealm:testpass").hexdigest()
            f.write(f"testuser:TestRealm:{ha1}\n")
        digest_password_file = os.path.join(work, "digest.htdigest")
        if os.geteuid() == 0:
            os.chown(digest_password_file, 0, www_data.pw_gid)
            os.chmod(digest_password_file, 0o640)
        else:
            os.chmod(digest_password_file, 0o600)

        with open(os.path.join(work, "mime.types"), "w") as f:
            f.write("text/html html htm shtml\ntext/plain txt\n")

        # Write httpd.conf
        conf_path = os.path.join(work, "httpd.conf")
        mods_dir = os.path.join(prefix, "modules")
        mod_lines = []
        rpaf_module_path = os.path.join(mods_dir, "mod_rpaf.so")
        if not os.path.isfile(rpaf_module_path):
            raise AssertionError(f"sanitizer build is missing mod_rpaf.so: {rpaf_module_path}")
        cgi_module = ("mod_cgid.so", "cgid_module") if mpm in ("worker", "event") else ("mod_cgi.so", "cgi_module")
        for mod_so, mod_sym in [
            ("mod_authn_file.so", "authn_file_module"),
            ("mod_authz_user.so", "authz_user_module"),
            ("mod_rpaf.so", "rpaf_module"),
            ("mod_authz_host.so", "authz_host_module"),
            ("mod_auth_basic.so", "auth_basic_module"),
            ("mod_auth_digest.so", "auth_digest_module"),
            ("mod_deflate.so", "deflate_module"),
            ("mod_substitute.so", "substitute_module"),
            ("mod_include.so", "include_module"),
            ("mod_ext_filter.so", "ext_filter_module"),
            ("mod_expires.so", "expires_module"),
            ("mod_filter.so", "filter_module"),
            ("mod_mime.so", "mime_module"),
            ("mod_dir.so", "dir_module"),
            ("mod_autoindex.so", "autoindex_module"),
            ("mod_alias.so", "alias_module"),
            ("mod_imagemap.so", "imagemap_module"),
            ("mod_rewrite.so", "rewrite_module"),
            ("mod_headers.so", "headers_module"),
            ("mod_log_config.so", "log_config_module"),
            cgi_module,
            ("mod_proxy.so", "proxy_module"),
            ("mod_proxy_http.so", "proxy_http_module"),
            ("mod_proxy_ajp.so", "proxy_ajp_module"),
            ("mod_proxy_connect.so", "proxy_connect_module"),
            ("mod_proxy_scgi.so", "proxy_scgi_module"),
            ("mod_proxy_balancer.so", "proxy_balancer_module"),
            ("mod_status.so", "status_module"),
            ("mod_ssl.so", "ssl_module"),
            ("mod_dav.so", "dav_module"),
            ("mod_dav_fs.so", "dav_fs_module"),
            ("mod_cern_meta.so", "cern_meta_module"),
            ("mod_usertrack.so", "usertrack_module"),
            ("mod_ident.so", "ident_module"),
            ("mod_unique_id.so", "unique_id_module"),
            ("mod_cache.so", "cache_module"),
            ("mod_disk_cache.so", "disk_cache_module"),
            ("mod_mem_cache.so", "mem_cache_module"),
        ]:
            p = os.path.join(mods_dir, mod_so)
            if os.path.exists(p):
                mod_lines.append(f"LoadModule {mod_sym} {p}")

        long_ssl_str = "A" * 1800
        header_redos_value = ("a" * 100) + "!"
        cgid_script_sock = (
            f'ScriptSock "{os.path.join(work, "logs/cgisock")}"'
            if mpm in ("worker", "event") else ""
        )
        itk_vhost = (
            f"""<VirtualHost 127.0.0.2:{http_port}>
    ServerName itk-same-user.local
    AssignUserID www-data www-data
    RewriteEngine On
    RewriteMap auditprg_itk "prg:{sys.executable} {rewrite_map_path}"
    RewriteMap auditio_itk "prg:{sys.executable} {rewrite_map_path}"
    RewriteMap auditread_itk "prg:{sys.executable} {rewrite_map_path}"
    RewriteMap audit-rand-itk rnd:{random_map_path}
    RewriteRule ^/rw-map/(.*)$ ${{auditprg_itk:$1}} [L]
    RewriteRule ^/rw-io/(.*)$ ${{auditio_itk:$1}} [L]
    RewriteRule ^/rw-read/(.*)$ ${{auditread_itk:$1}} [L]
    RewriteRule ^/rw-rand/(.*)$ ${{audit-rand-itk:$1}} [L]
    <Directory "{work}/htdocs/digest">
        AuthType Digest
        AuthName "TestRealm"
        AuthDigestDomain /digest/
        AuthDigestProvider file
        AuthUserFile "{work}/digest.htdigest"
        AuthDigestNcCheck On
        Require valid-user
    </Directory>
    <Directory "{work}/htdocs/digest-unlimited">
        AuthType Digest
        AuthName "TestRealm"
        AuthDigestDomain /digest-unlimited/
        AuthDigestProvider file
        AuthDigestNonceLifetime -1
        AuthDigestNcCheck On
        AuthUserFile "{work}/digest.htdigest"
        Require valid-user
    </Directory>
    <Directory "{work}/htdocs/digest-zero">
        AuthType Digest
        AuthName "TestRealm"
        AuthDigestDomain /digest-zero/
        AuthDigestProvider file
        AuthDigestNonceLifetime 0
        AuthDigestNcCheck Off
        AuthUserFile "{work}/digest.htdigest"
        Require valid-user
    </Directory>
</VirtualHost>"""
            if mpm == "itk" else ""
        )
        itk_nobody_vhost = (
            f"""<VirtualHost 127.0.0.2:{http_port}>
    ServerName itk-nobody.local
    AssignUserID nobody nogroup
</VirtualHost>"""
            if mpm == "itk" and not itk_same_user else ""
        )
        server_user = "www-data"
        itk_listen = f"Listen 127.0.0.2:{http_port}" if mpm == "itk" else ""
        itk_name_vhost = f"NameVirtualHost 127.0.0.2:{http_port}" if mpm == "itk" else ""
        conf = f"""ServerRoot "{work}"
User {server_user}
Group {server_user}
PidFile "{work}/logs/httpd.pid"
LockFile "{work}/logs/accept.lock"
ErrorLog "{work}/logs/error.log"
LogLevel warn
LogFormat "%P" audit_worker_pid
CustomLog "{work}/logs/worker-pids.log" audit_worker_pid
Listen 127.0.0.1:{http_port}
{itk_listen}
{itk_name_vhost}
Listen 127.0.0.1:{unsafe_http_port}
Listen 127.0.0.1:{https_port}
ServerName localhost
LimitInternalRecursion 64 64
RequestReadTimeout header=5-10,minrate=2000000 body=5-10,minrate=2000000
AuthDigestShmemSize 4k
ForensicLog "{work}/forensic.log"
Header set X-Audit-Anchor "prefix-one-mid-one-suffix"
Header edit X-Audit-Anchor "^prefix-(one)-mid-one-suffix$" "begin-$1-end"
Header set X-Audit-Zero "abc"
Header edit* X-Audit-Zero "(^|$)" "x"
Header add X-Audit-Multi "one"
Header add X-Audit-Multi "two"
Header edit* X-Audit-Multi "^(one|two)$" "value-$1"
<Location "/header-redos.txt">
    Header set X-Audit-ReDoS "{header_redos_value}"
    Header edit X-Audit-ReDoS "^(a+)+$" "safe"
</Location>
TypesConfig "{work}/mime.types"
DocumentRoot "{work}/htdocs"
<Directory "{work}/htdocs">
    MetaFiles On
</Directory>
AliasMatch "^/alias-denied/(a+)+$" "{work}/htdocs/alias-denied/$1"
DirectoryIndex index.html
HttpProtocolOptions Strict
{itk_vhost}
{itk_nobody_vhost}
<VirtualHost 127.0.0.1:{unsafe_http_port}>
    ServerName unsafe.local
    DocumentRoot "{work}/htdocs"
    HttpProtocolOptions Unsafe
</VirtualHost>

{chr(10).join(mod_lines)}
RPAF_Enable On
RPAF_SetHostName Off
RPAF_ProxyIPs 127.0.0.1
RPAF_Header X-Forwarded-For
{cgid_script_sock}
ExtFilterDefine valid_stage ftype=21 cmd=/bin/cat

<IfModule mod_ssl.c>
    SSLRandomSeed startup builtin
    SSLRandomSeed connect builtin
    SSLSessionCache "{session_cache}:{work}/logs/ssl_scache{session_cache_size}"
    SSLSessionCacheTimeout {session_cache_timeout}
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

<Directory "{work}/htdocs/digest-unlimited">
    AuthType Digest
    AuthName "TestRealm"
    AuthDigestDomain /digest-unlimited/
    AuthDigestProvider file
    AuthDigestNonceLifetime -1
    AuthDigestNcCheck On
    AuthUserFile "{work}/digest.htdigest"
    Require valid-user
</Directory>

<Directory "{work}/htdocs/digest-zero">
    AuthType Digest
    AuthName "TestRealm"
    AuthDigestDomain /digest-zero/
    AuthDigestProvider file
    AuthDigestNonceLifetime 0
    AuthDigestNcCheck Off
    AuthUserFile "{work}/digest.htdigest"
    Require valid-user
</Directory>

<Directory "{work}/htdocs/sub">
    AddOutputFilterByType SUBSTITUTE text/html text/plain
    Substitute "s/foo/bar/"
    Substitute "s/a*/x/"
</Directory>

<Directory "{work}/htdocs/sub-chain">
    AddOutputFilterByType SUBSTITUTE text/plain
    Substitute "s/alpha/beta/n"
    Substitute "s/sample/example/n"
</Directory>

<Directory "{work}/htdocs/sub-anchors">
    SetOutputFilter SUBSTITUTE
    Substitute "s/^alpha/start/"
    Substitute "s/$/-end/"
</Directory>

<Directory "{work}/htdocs/autoindex">
    Options +Indexes
    IndexOptions FancyIndexing ScanHTMLTitles
</Directory>

<Directory "{work}/htdocs/negotiation">
    Options +MultiViews
    AddHandler type-map .var
    AddLanguage en .en
    AddType text/plain .txt
    <Files "denied.var">
        Order allow,deny
        Deny from all
    </Files>
</Directory>

<LocationMatch "^/redos/(a+)+$">
    Order allow,deny
    Allow from all
</LocationMatch>
<Location "/regex-denied/">
    Order allow,deny
    Allow from all
</Location>
<LocationMatch "^/regex-denied/(a+)+$">
    Order deny,allow
    Deny from all
</LocationMatch>

<Directory "{work}/htdocs">
    Options +Includes
    AddType text/html .shtml
    AddOutputFilter INCLUDES .shtml
</Directory>

<Directory "{work}/htdocs/dav">
    DAV On
</Directory>
<Location "/dav/copy-denied">
    Order allow,deny
    Deny from all
</Location>
DAVLockDB "{work}/logs/davlock"

ScriptAlias /cgi-bin/ "{work}/cgi-bin/"
<Directory "{work}/cgi-bin">
    AllowOverride None
    Options +ExecCGI
</Directory>

RewriteEngine On
RewriteLock "{work}/logs/rewrite.lock"
RewriteMap auditprg "prg:{sys.executable} {rewrite_map_path}"
RewriteMap auditio "prg:{sys.executable} {rewrite_map_path}"
RewriteMap auditread "prg:{sys.executable} {rewrite_map_path}"
RewriteMap audit-rand rnd:{random_map_path}
RewriteRule ^/rw-ok$ /index.html [L]
RewriteRule ^/rw-cookie$ /index.html [CO=audit:value:localhost:bad:/,L]
RewriteRule ^/rw-expand$ /{rewrite_expand} [L]
RewriteRule ^/rw-map/(.*)$ ${{auditprg:$1}} [L]
RewriteRule ^/rw-io/(.*)$ ${{auditio:$1}} [L]
RewriteRule ^/rw-read/(.*)$ ${{auditread:$1}} [L]
RewriteRule ^/rw-rand/(.*)$ ${{audit-rand:$1}} [L]
AddHandler imap-file .map

ProxyPass /proxy-http/ http://127.0.0.1:{backend_port}/
ProxyPassReverse /proxy-http/ http://127.0.0.1:{backend_port}/
ProxyPass /balancer-manager !
<Proxy "balancer://audit-balancer">
    BalancerMember "http://127.0.0.1:{backend_port}" route=audit1
    ProxySet lbmethod=bybusyness
</Proxy>
ProxyPass /proxy-balancer/ balancer://audit-balancer/
ExtendedStatus On
<Location "/server-status">
    SetHandler server-status
    Order deny,allow
    Deny from all
    Allow from 127.0.0.1
</Location>
<Location "/balancer-manager">
    SetHandler balancer-manager
    Order deny,allow
    Deny from all
    Allow from 127.0.0.1
</Location>
ProxyPassMatch ^/proxypass-denied/(a+)+$ http://127.0.0.1:{backend_port}/
ProxyRemoteMatch ^http://127[.]0[.]0[.]1:{backend_port}/remote/(a+)+$ http://127.0.0.1:{backend_port}/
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
<Proxy ~ "proxy:^http://127[.]0[.]0[.]1:{backend_port}/acl-proxy$">
    Order deny,allow
    Deny from all
</Proxy>
<ProxyMatch "^http://127[.]0[.]0[.]1:{backend_port}/acl-match$">
    Order deny,allow
    Deny from all
</ProxyMatch>
<IfModule mod_deflate.c>
    AddOutputFilterByType DEFLATE text/html text/plain
    DeflateFilterNote Ratio deflate_ratio
</IfModule>
<IfModule mod_filter.c>
    FilterDeclare AUDIT_INT
    FilterProvider AUDIT_INT DEFLATE req=X-Audit-Number =1
    <Location "/filter-int.bin">
        FilterChain AUDIT_INT
    </Location>
</IfModule>
LogFormat "%{{deflate_ratio}}n" audit_deflate
CustomLog "{work}/logs/deflate.log" audit_deflate

<IfModule mod_mem_cache.c>
    CacheEnable mem /sub/
    MCacheSize 1024
    MCacheMaxObjectCount 100
    MCacheMaxObjectSize 65536
</IfModule>
<IfModule mod_disk_cache.c>
    CacheRoot "{work}/cache-disk"
    CacheEnable disk /disk/
    CacheDirLevels 1
    CacheDirLength 1
</IfModule>
<Directory "{work}/htdocs/disk">
    Header set Cache-Control "max-age=60"
    Header set Vary "User-Agent"
</Directory>
<Location "/disk/max-age-overflow">
    Header set Cache-Control "max-age=9223372036855"
</Location>

<IfModule mod_usertrack.c>
    CookieTracking on
</IfModule>
"""
        # httpd drops to www-data for request processing.  Keep the workspace
        # itself non-listable and grant write access only to runtime directories.
        os.chmod(work, 0o711)
        for sub in ("logs", "htdocs/dav", "cache-disk"):
            runtime_dir = os.path.join(work, sub)
            if os.geteuid() == 0:
                os.chown(runtime_dir, www_data.pw_uid, www_data.pw_gid)
            # The ITK profile serves the main vhost as nobody and its second
            # vhost as www-data. Both identities need the same temporary log,
            # DAV-lock, and cache directories for this harness run.
            os.chmod(runtime_dir, 0o777 if mpm == "itk" else 0o700)
        with open(conf_path, "w") as f:
            f.write(conf)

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
        httpd_realpath = os.path.realpath(httpd_bin)

        def argv_identifies_httpd(argv):
            return any(os.path.realpath(arg) == httpd_realpath for arg in argv)

        env = cli_env.copy()
        detect_leaks = 0 if (mpm == "itk" and not itk_same_user) else 1
        env["ASAN_OPTIONS"] = f"detect_leaks={detect_leaks}:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

        env_t = cli_env.copy()
        subprocess.run([httpd_bin, "-t", "-f", conf_path], env=env_t, check=True)
        invalid_ssl_depth_conf = os.path.join(work, "invalid-ssl-verify-depth.conf")
        with open(conf_path, "r") as source, open(invalid_ssl_depth_conf, "w") as target:
            target.write(source.read())
            target.write("\nSSLVerifyDepth garbage\n")
        invalid_ssl_depth = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_ssl_depth_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_ssl_depth, "mod_ssl accepted malformed SSLVerifyDepth")
        invalid_filter_number_conf = os.path.join(work, "invalid-filter-provider-number.conf")
        with open(conf_path, "r") as source:
            filter_number_config = source.read()
        filter_number_config = filter_number_config.replace(
            "FilterProvider AUDIT_INT DEFLATE req=X-Audit-Number =1",
            "FilterProvider AUDIT_INT DEFLATE req=X-Audit-Number =1garbage",
        )
        with open(invalid_filter_number_conf, "w") as target:
            target.write(filter_number_config)
        invalid_filter_number = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_filter_number_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_filter_number, "mod_filter accepted malformed integer FilterProvider match")
        for directive, value in (("ListenBacklog", "12garbage"),
                                 ("SendBufferSize", "512garbage"),
                                 ("ReceiveBufferSize", "512garbage"),
                                 ("DeflateWindowSize", "12garbage"),
                                 ("CacheMaxExpire", "12garbage"),
                                 ("CacheDefaultExpire", "12garbage"),
                                 ("CacheLastModifiedFactor", "0.1garbage"),
                                 ("CacheDirLevels", "2garbage"),
                                 ("CacheDirLength", "2garbage"),
                                 ("ProxyMaxForwards", "3garbage"),
                                 ("ProxyReceiveBufferSize", "512garbage"),
                                 ("IdentityCheckTimeout", "10garbage"),
                                 ("DAVMinTimeout", "30garbage")):
            invalid_listen_conf = os.path.join(work, "invalid-listen.conf")
            with open(conf_path, "r") as source, open(invalid_listen_conf, "w") as target:
                target.write(source.read())
                target.write("\n%s %s\n" % (directive, value))
            invalid_listen = subprocess.run(
                [httpd_bin, "-t", "-f", invalid_listen_conf], env=env_t,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            assert_expected_failure(invalid_listen, "httpd accepted malformed %s" % directive)
        invalid_proxy_remote_conf = os.path.join(work, "invalid-proxy-remote-port.conf")
        with open(conf_path, "r") as source, open(invalid_proxy_remote_conf, "w") as target:
            target.write(source.read())
            target.write("\nProxyRemote audit-proxy http://127.0.0.1:8080garbage\n")
        invalid_proxy_remote = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_proxy_remote_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_proxy_remote, "Apache accepted a malformed ProxyRemote port")
        invalid_ftype_conf = os.path.join(work, "invalid-ftype.conf")
        with open(conf_path, "r") as source, open(invalid_ftype_conf, "w") as target:
            target.write(source.read())
            target.write("\nExtFilterDefine invalid_ftype ftype=20garbage cmd=/bin/cat\n")
        invalid_ftype = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_ftype_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_ftype, "mod_ext_filter accepted a non-numeric ftype")
        invalid_expires_conf = os.path.join(work, "invalid-expires.conf")
        with open(conf_path, "r") as source, open(invalid_expires_conf, "w") as target:
            target.write(source.read())
            target.write('\nExpiresDefault "access plus 2garbage days"\n')
        invalid_expires = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_expires_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_expires, "mod_expires accepted a malformed numeric duration")
        invalid_expires_legacy_conf = os.path.join(work, "invalid-expires-legacy.conf")
        with open(conf_path, "r") as source, open(invalid_expires_legacy_conf, "w") as target:
            target.write(source.read())
            target.write("\nExpiresDefault A2garbage\n")
        invalid_expires_legacy = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_expires_legacy_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_expires_legacy, "mod_expires accepted a malformed legacy numeric duration")
        invalid_rewrite_conf = os.path.join(work, "invalid-rewrite-redirect.conf")
        with open(conf_path, "r") as source, open(invalid_rewrite_conf, "w") as target:
            target.write(source.read())
            target.write("\nRewriteRule ^/bad-redirect$ /target [R=permant]\n")
        invalid_rewrite = subprocess.run(
            [httpd_bin, "-t", "-f", invalid_rewrite_conf], env=env_t,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert_expected_failure(invalid_rewrite, "mod_rewrite accepted an invalid redirect status word")
        cmd = [httpd_bin, "-f", conf_path, "-DFOREGROUND"]
        if profile_tool == "heaptrack":
            # This profile measures request handling in one process. Real
            # parent graceful reloads are a separate profile mode and are not
            # claimed or exercised here.
            cmd.append("-X")
        if use_valgrind:
            cmd = [
                "valgrind",
                "--tool=memcheck",
                "--track-origins=yes",
                "--error-exitcode=1",
                "--leak-check=full",
                "--show-leak-kinds=all",
                "--errors-for-leak-kinds=definite",
                "--leak-resolution=high",
                "--num-callers=40",
                "--keep-debuginfo=yes",
                f"--log-file={vg_dir}/valgrind-%p.log",
                f"--suppressions={valgrind_supp}",
            ] + cmd
        elif profile_tool == "massif":
            cmd = [
                "valgrind", "--tool=massif", "--time-unit=B", "--massif-out-file=" +
                os.path.join(profile_dir, "massif.%p.out"),
            ] + cmd
        elif profile_tool == "heaptrack":
            # -X keeps prefork request processing in the traced process.
            cmd = ["heaptrack", "-o",
                   os.path.join(profile_dir, "heaptrack")] + cmd
        if mpm == "itk":
            forensic_path = os.path.join(work, "forensic.log")
            with open(forensic_path, "ab"):
                pass
            # ITK requests can be handled by either configured test identity.
            # The parent work directory is private to this process, so the
            # temporary forensic file can be writable by both request users.
            os.chmod(forensic_path, 0o666)
        httpd_stdout_path = os.path.join(work, "httpd.stdout")
        httpd_stderr_path = os.path.join(work, "httpd.stderr")
        httpd_stdout_file = open(httpd_stdout_path, "wb")
        httpd_stderr_file = open(httpd_stderr_path, "wb")
        httpd_proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=httpd_stdout_file,
            stderr=httpd_stderr_file,
            start_new_session=True,
        )

        # Wait for HTTP port
        for _ in range(80 if slow_run else 30):
            if httpd_proc.poll() is not None:
                httpd_proc.wait()
                httpd_stdout_file.flush()
                httpd_stderr_file.flush()
                stdout_out = open(httpd_stdout_path, "rb").read()
                stderr_out = open(httpd_stderr_path, "rb").read()
                raise AssertionError(
                    "httpd exited before opening its HTTP listener "
                    f"(exit={httpd_proc.returncode})\n"
                    f"=== STDOUT ===\n{stdout_out.decode(errors='replace')[-4000:]}\n"
                    f"=== STDERR ===\n{stderr_out.decode(errors='replace')[-4000:]}"
                )
            try:
                with socket.create_connection(("127.0.0.1", http_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.25 if slow_run else 0.1)

        if mpm == "itk" and session_cache == "dbm" and os.geteuid() == 0:
            # mod_ssl may create the DBM cache files before ITK switches the
            # request process to its configured service identity. Give the
            # default www-data vhost ownership before the first TLS request.
            for cache_path in glob.glob(os.path.join(work, "logs", "ssl_scache*")):
                if os.path.isfile(cache_path):
                    os.chown(cache_path, www_data.pw_uid, www_data.pw_gid)
                    os.chmod(cache_path, 0o600)

        # 1. Core HTTP, pipelining, smuggling checks
        print("[1/7] HTTP parsing, pipelining, and smuggling regressions", flush=True)
        r = raw_http(http_port, b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nX: 1\r\n\r\nGET /rw-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in r and b"HELLO_APACHE22_SAN" in r, f"Pipeline failed: {r[:200]}"
        meta_status = raw_http(
            http_port,
            b"GET /meta-status.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        assert b"500 Internal Server Error" in meta_status, (
            f"mod_cern_meta accepted malformed status: {meta_status[:160]}"
        )
        unsafe_header = raw_http(
            unsafe_http_port,
            b"GET /index.html HTTP/1.1\r\nHost: unsafe.local\r\nX: 1\r\n"
            b"Connection: close\r\n\r\n",
        )
        assert b"200 OK" in unsafe_header and b"HELLO_APACHE22_SAN" in unsafe_header, (
            f"Unsafe mode rejected a one-character header name: {unsafe_header[:160]}"
        )
        empty_unsafe_header = raw_http(
            unsafe_http_port,
            b"GET /index.html HTTP/1.1\r\nHost: unsafe.local\r\n: empty\r\n"
            b"Connection: close\r\n\r\n",
        )
        assert b"400 Bad Request" in empty_unsafe_header, (
            "Unsafe mode accepted an empty header name"
        )

        forensic_response = raw_http(
            http_port,
            b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n"
            b"X-Forensic: forensic|value%42\r\nConnection: close\r\n\r\n",
        )
        assert b"200 OK" in forensic_response, "forensic logging request failed"
        with open(os.path.join(work, "forensic.log"), "rb") as f:
            forensic_log = f.read()
        assert b"|X-Forensic:forensic%7cvalue%2542" in forensic_log, (
            f"forensic field escaping/record sizing failed: {forensic_log[-512:]}"
        )

        map_ip = "127.0.0.2" if mpm == "itk" else "127.0.0.1"
        map_host = "itk-same-user.local" if mpm == "itk" else "localhost"
        map_host_header = f"Host: {map_host}".encode()

        def raw_http_map(request):
            return raw_http(
                http_port,
                request.replace(b"Host: localhost", map_host_header, 1),
                host=map_ip,
            )

        try:
            with urllib.request.urlopen(
                urllib.request.Request(
                    f"http://{map_ip}:{http_port}/rw-map/ok",
                    headers={"Host": map_host},
                ), timeout=10
            ) as resp:
                map_status, map_body = resp.status, resp.read()
        except urllib.error.HTTPError as error:
            map_status, map_body = error.code, error.read()
        assert map_status == 200 and b"HELLO_APACHE22_SAN" in map_body, (
            f"RewriteMap prg normal response failed: status={map_status}, body={map_body[:200]!r}"
        )

        for map_name in ("coordinates.map", "coordinates-max.map"):
            with urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}/{map_name}?5,5", timeout=5
            ) as resp:
                assert resp.status == 200 and b"HELLO_APACHE22_SAN" in resp.read(), (
                    f"Imagemap coordinate parsing failed for {map_name}"
                )
        invalid_imagemap = raw_http(
            http_port,
            b"GET /coordinates.map?1,,1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        assert b"Location: /index.html" not in invalid_imagemap, (
            "Imagemap parser accepted coordinates beyond an empty coordinate field"
        )

        def fetch_random_map_value(_index):
            with urllib.request.urlopen(
                urllib.request.Request(
                    f"http://{map_ip}:{http_port}/rw-rand/key",
                    headers={"Host": map_host},
                ), timeout=5
            ) as resp:
                return resp.status, resp.read()

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            random_map_results = list(executor.map(fetch_random_map_value, range(32)))
        assert all(status == 200 and b"HELLO_APACHE22_SAN" in body
                   for status, body in random_map_results), (
            "Concurrent RewriteMap rnd requests failed"
        )

        oversize = raw_http_map(
            b"GET /rw-map/oversize HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        assert len(oversize) < 8192, "RewriteMap prg oversized value escaped its response bound"
        after_oversize = raw_http_map(
            b"GET /rw-map/ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        assert b"200 OK" in after_oversize and b"HELLO_APACHE22_SAN" in after_oversize, (
            "oversized RewriteMap output desynchronized the shared program pipe"
        )
        rw_io_eof = raw_http_map(
            b"GET /rw-read/exit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        rw_io_started = raw_http_map(
            b"GET /rw-io/closein HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        rw_io_closed = raw_http_map(
            b"GET /rw-io/normal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        assert all(b"HTTP/1." in response for response in
                   (rw_io_eof, rw_io_started, rw_io_closed)), (
            "RewriteMap prg I/O errors did not produce HTTP responses"
        )
        assert httpd_proc.poll() is None, "RewriteMap prg I/O failure terminated httpd"
        rewrite_errors = open(os.path.join(work, "logs/error.log"), errors="replace").read()
        assert "RewriteMap response exceeds" in rewrite_errors, (
            "RewriteMap prg oversized response was not rejected"
        )
        assert "failed to read RewriteMap response" in rewrite_errors, (
            "RewriteMap prg EOF was not handled as an I/O failure"
        )
        assert "failed to write RewriteMap key" in rewrite_errors, (
            "RewriteMap prg closed stdin was not handled as an I/O failure"
        )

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

        def balancer_request(_):
            with urllib.request.urlopen(
                urllib.request.Request(
                    f"http://{map_ip}:{http_port}/proxy-balancer/busy-check",
                    headers={
                        "Host": "itk-same-user.local" if mpm == "itk" else "localhost"
                    },
                ), timeout=10
            ) as resp:
                return resp.status, resp.read()

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            balancer_results = list(executor.map(balancer_request, range(32)))
        assert all(status == 200 and body == b"BACKEND_HTTP_OK"
                   for status, body in balancer_results), (
            f"concurrent proxy balancer selection or busy counter failed: {balancer_results!r}"
        )

        def fetch_status(path):
            with urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}{path}", timeout=10
            ) as resp:
                body = resp.read()
                assert resp.status == 200, f"status endpoint returned {resp.status}"
                return body

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            short_statuses = list(executor.map(
                lambda _: fetch_status("/server-status?auto"), range(16)
            ))
            full_statuses = list(executor.map(
                lambda _: fetch_status("/server-status"), range(8)
            ))
        assert all(b"BusyWorkers:" in body and b"Scoreboard:" in body
                   for body in short_statuses), (
            "short server-status response omitted live scoreboard fields"
        )
        assert all(b"Server Status" in body and b"Scoreboard" in body
                   for body in full_statuses), (
            "full server-status response omitted scoreboard details"
        )
        if session_cache == "shmcb":
            assert all(b"SHMCB" in body for body in full_statuses), (
                "full status did not invoke the SHMCB cache status hook"
            )

        manager_body = fetch_status("/balancer-manager")
        assert b"Balancer Manager" in manager_body and b"audit-balancer" in manager_body, (
            "balancer-manager handler was not exercised"
        )

        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/index.html") as resp:
            assert resp.headers.get("X-Audit-Anchor") == "begin-one-end"
            assert resp.headers.get("X-Audit-Zero") == "xabcx"
            assert sorted(resp.headers.get_all("X-Audit-Multi", [])) == ["value-one", "value-two"]

        disk_response_headers = []
        for _ in range(2):
            disk_req = urllib.request.Request(
                f"http://127.0.0.1:{http_port}/disk/index.html",
                headers={"User-Agent": "disk-cache-audit"},
            )
            with urllib.request.urlopen(disk_req) as resp:
                assert resp.status == 200 and resp.read() == b"DISK_CACHE_OK\n"
                disk_response_headers.append(dict(resp.headers.items()))

        def fetch_varying_disk_variant(index):
            req = urllib.request.Request(
                f"http://127.0.0.1:{http_port}/disk/index.html",
                headers={"User-Agent": f"disk-cache-concurrent-{index}"},
            )
            with urllib.request.urlopen(req) as resp:
                return resp.status, resp.read()

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            concurrent_results = list(executor.map(fetch_varying_disk_variant, range(8)))
        assert concurrent_results == [(200, b"DISK_CACHE_OK\n")] * 8, (
            f"concurrent Vary cache requests returned inconsistent bodies: {concurrent_results}"
        )
        cache_root = os.path.join(work, "cache-disk")
        disk_files = [os.path.relpath(os.path.join(root, name), cache_root)
                      for root, _, names in os.walk(cache_root) for name in names]
        assert len(disk_files) >= 3, (
            f"mod_disk_cache did not publish vary/header/body files: "
            f"files={disk_files}, headers={disk_response_headers}"
        )
        for _ in range(2):
            with urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}/disk/max-age-overflow"
            ) as resp:
                assert resp.status == 200 and resp.read() == b"MAX_AGE_OVERFLOW_OK\n", (
                    "disk cache failed to clamp an overflowing max-age value"
                )

        r_deflate = raw_http(http_port, b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in r_deflate and b"Content-Encoding: gzip" in r_deflate, f"mod_deflate failed: {r_deflate[:200]}"
        ratio_response = raw_http(
            http_port,
            b"GET /deflate.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        assert b"200 OK" in ratio_response and b"Content-Encoding: gzip" in ratio_response, (
            f"large text response was not compressed: {ratio_response[:200]}"
        )
        with open(os.path.join(work, "logs/deflate.log"), "r") as ratio_log:
            ratio_lines = [line.strip() for line in ratio_log if line.strip()]
        assert ratio_lines and ratio_lines[-1].isdigit() and 0 < int(ratio_lines[-1]) < 100, (
            f"DeflateFilterNote Ratio was not a useful percentage: {ratio_lines[-1:]!r}"
        )
        filter_numeric_valid = raw_http(
            http_port,
            b"GET /filter-int.bin HTTP/1.1\r\nHost: localhost\r\n"
            b"Accept-Encoding: gzip\r\nX-Audit-Number: 1\r\nConnection: close\r\n\r\n",
        )
        filter_numeric_invalid = raw_http(
            http_port,
            b"GET /filter-int.bin HTTP/1.1\r\nHost: localhost\r\n"
            b"Accept-Encoding: gzip\r\nX-Audit-Number: 1garbage\r\nConnection: close\r\n\r\n",
        )
        assert b"Content-Encoding: gzip" in filter_numeric_valid, (
            f"mod_filter rejected valid numeric request header: {filter_numeric_valid[:200]!r}"
        )
        assert b"Content-Encoding: gzip" not in filter_numeric_invalid, (
            f"mod_filter accepted malformed numeric request header: {filter_numeric_invalid[:200]!r}"
        )

        r_range = raw_http(http_port, b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-5,3-10\r\nConnection: close\r\n\r\n")
        assert b"206 Partial Content" in r_range, f"Range failed: {r_range[:120]}"

        for invalid_range in (b"bytes=+0-2", b"bytes=0- 2"):
            bad_range = raw_http(
                http_port,
                b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nRange: "
                + invalid_range + b"\r\nConnection: close\r\n\r\n",
            )
            assert b"200 OK" in bad_range, (
                f"Malformed byte range was accepted: {invalid_range!r}"
            )

        # 2. HTTPS / TLS + concurrent ab
        print("[2/7] TLS, session resumption, and concurrent HTTPS requests", flush=True)
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(f"https://127.0.0.1:{https_port}/index.html", context=ctx) as resp:
            assert resp.status == 200 and b"HELLO_APACHE22_SAN" in resp.read()
        with urllib.request.urlopen(f"https://127.0.0.1:{https_port}/ssl-expr", context=ctx) as resp:
            assert resp.status == 200 and b"SSL_EXPR_OK" in resp.read()

        resume_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        resume_ctx.check_hostname = False
        resume_ctx.verify_mode = ssl.CERT_NONE
        resume_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        resume_ctx.options |= ssl.OP_NO_TICKET

        def tls_session_request(session=None):
            with socket.create_connection(("127.0.0.1", https_port), timeout=5) as raw_sock:
                with resume_ctx.wrap_socket(raw_sock, server_hostname="localhost", session=session) as tls_sock:
                    reused = tls_sock.session_reused
                    current_session = tls_sock.session
                    tls_sock.sendall(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    response = b""
                    while True:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                    assert b"200 OK" in response, f"TLS session request failed: {response[:120]}"
                    return current_session, reused

        session1, reused1 = tls_session_request()
        assert not reused1 and session1.id, "first TLS connection did not create an ID session"
        session2, reused2 = tls_session_request(session1)
        assert reused2, f"{session_cache} did not resume an unexpired TLS session"
        time.sleep(session_cache_timeout + 1)
        _, reused_expired = tls_session_request(session2)
        assert not reused_expired, f"{session_cache} resumed an expired TLS session"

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
            for args, expected in (
                (["-n", "100", "-c", "10"], 100),
                (["-n", "5", "-c", "1", "-f", "TLS1.2"], 5),
            ):
                ab_run = subprocess.run(
                    [ab_bin, *args, f"https://127.0.0.1:{https_port}/index.html"],
                    env=env_t, check=True, capture_output=True, text=True,
                )
                assert re.search(rf"Complete requests:\s+{expected}\b", ab_run.stdout), (
                    f"ab completed-request count is wrong: {ab_run.stdout[-1000:]}"
                )
                assert re.search(r"Failed requests:\s+0\b", ab_run.stdout), (
                    f"ab reported failed HTTPS requests: {ab_run.stdout[-1000:]}"
                )
                assert "SSL write failed" not in ab_run.stderr, ab_run.stderr

            for postfile in (post_empty, post_body):
                subprocess.run(
                    [ab_bin, "-n", "1", "-c", "1", "-p", postfile,
                     "-T", "text/plain", f"http://127.0.0.1:{http_port}/cgi-bin/env.sh"],
                    env=env_t, check=True, stdout=subprocess.DEVNULL,
                )
            for bad_postfile in (post_missing, post_directory):
                bad_post = subprocess.run(
                    [ab_bin, "-n", "1", "-c", "1", "-p", bad_postfile,
                     "-T", "text/plain", f"http://127.0.0.1:{http_port}/cgi-bin/env.sh"],
                    env=env_t, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                assert_expected_failure(bad_post, f"ab accepted invalid POST data: {bad_postfile}")

            interrupted_ab = subprocess.Popen(
                [ab_bin, "-n", "1000000", "-c", "10",
                 f"http://127.0.0.1:{http_port}/index.html"],
                env=env_t, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.2)
            interrupted_ab.send_signal(signal.SIGINT)
            interrupted_stdout, interrupted_stderr = interrupted_ab.communicate(timeout=10)
            assert interrupted_ab.returncode == 0, (
                f"ab SIGINT shutdown failed: {interrupted_stderr[-1000:]}"
            )
            assert re.search(r"Complete requests:\s+\d+", interrupted_stdout), (
                "ab did not print its summary after SIGINT"
            )

        # 3. Basic & Digest Auth (including replay block & concurrency)
        print("[3/7] Basic/Digest authentication, replay rejection, and concurrency", flush=True)
        import base64
        b_auth = base64.b64encode(b"testuser:testpass").decode()
        digest_ip = "127.0.0.2" if mpm == "itk" else "127.0.0.1"
        req = urllib.request.Request(f"http://127.0.0.1:{http_port}/basic/", headers={"Authorization": f"Basic {b_auth}"})
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200

        try:
            urllib.request.urlopen(f"http://{digest_ip}:{http_port}/digest/")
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
            rq = urllib.request.Request(f"http://{digest_ip}:{http_port}/digest/", headers={"Authorization": ah})
            return urllib.request.urlopen(rq).status

        def fresh_digest_challenge(path="/digest/"):
            try:
                urllib.request.urlopen(f"http://{digest_ip}:{http_port}{path}")
                raise AssertionError("Expected Digest challenge")
            except urllib.error.HTTPError as e:
                challenge = e.headers.get("WWW-Authenticate", "")
            return (re.search(r'nonce="([^"]+)"', challenge).group(1),
                    re.search(r'opaque="([^"]+)"', challenge).group(1))

        def digest_for(n, op, nc_str, path="/digest/", allow_http_error=False):
            path_ha2 = hashlib.md5(f"GET:{path}".encode()).hexdigest()
            resp_h = hashlib.md5(f"{ha1}:{n}:{nc_str}:0a4f113b:auth:{path_ha2}".encode()).hexdigest()
            ah = f'Digest username="testuser", realm="TestRealm", nonce="{n}", uri="{path}", qop=auth, nc={nc_str}, cnonce="0a4f113b", response="{resp_h}", opaque="{op}"'
            rq = urllib.request.Request(f"http://{digest_ip}:{http_port}{path}", headers={"Authorization": ah})
            try:
                return urllib.request.urlopen(rq).status
            except urllib.error.HTTPError as e:
                if allow_http_error:
                    return e.code, e.headers.get("WWW-Authenticate", "")
                raise AssertionError(
                    f"Digest authorization failed for {path}: HTTP {e.code}; "
                    f"challenge={e.headers.get('WWW-Authenticate', '')}"
                ) from e

        assert do_digest("00000001") == 200
        malformed_nonce, malformed_opaque = fresh_digest_challenge()
        status, _challenge = digest_for(
            malformed_nonce, malformed_opaque + "suffix", "00000001",
            allow_http_error=True,
        )
        assert status == 401, "Digest accepted an opaque value with a non-hex suffix"
        try:
            do_digest("00000001")
            raise AssertionError("Replay should be blocked with 401")
        except urllib.error.HTTPError as e:
            assert e.code == 401

        for i in range(2, 6):
            assert do_digest(f"{i:08x}") == 200

        def do_fresh_digest(_idx):
            try:
                urllib.request.urlopen(f"http://{digest_ip}:{http_port}/digest/")
                raise AssertionError("Expected 401")
            except urllib.error.HTTPError as e:
                h = e.headers.get("WWW-Authenticate", "")
            n = re.search(r'nonce="([^"]+)"', h).group(1)
            op = re.search(r'opaque="([^"]+)"', h).group(1)
            rh = hashlib.md5(f"{ha1}:{n}:00000001:0a4f113b:auth:{ha2}".encode()).hexdigest()
            ah = f'Digest username="testuser", realm="TestRealm", nonce="{n}", uri="/digest/", qop=auth, nc=00000001, cnonce="0a4f113b", response="{rh}", opaque="{op}"'
            rq = urllib.request.Request(f"http://{digest_ip}:{http_port}/digest/", headers={"Authorization": ah})
            return urllib.request.urlopen(rq).status

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(do_fresh_digest, i) for i in range(8)]
            for ft in futs:
                assert ft.result() == 200

        # A small replay table must reclaim storage without accepting a retired nonce.
        pressure_started = time.monotonic()
        pressure_nonce, pressure_opaque = fresh_digest_challenge()
        assert digest_for(pressure_nonce, pressure_opaque, "00000001") == 200
        for _ in range(80):
            fresh_nonce, fresh_opaque = fresh_digest_challenge()
            assert digest_for(fresh_nonce, fresh_opaque, "00000001") == 200
        status, challenge = digest_for(
            pressure_nonce, pressure_opaque, "00000002", allow_http_error=True
        )
        assert status == 401, "A retired Digest nonce remained valid after table saturation"
        assert "stale=true" in challenge
        print(f"DIGEST_REPLAY_PRESSURE: 80 fresh identities reclaimed storage in {time.monotonic() - pressure_started:.3f}s")

        unlimited_path = "/digest-unlimited/"
        unlimited_nonce, unlimited_opaque = fresh_digest_challenge(unlimited_path)
        assert digest_for(unlimited_nonce, unlimited_opaque, "00000001", unlimited_path) == 200
        for _ in range(80):
            fresh_nonce, fresh_opaque = fresh_digest_challenge(unlimited_path)
            assert digest_for(fresh_nonce, fresh_opaque, "00000001", unlimited_path) == 200
        status, challenge = digest_for(
            unlimited_nonce, unlimited_opaque, "00000002", unlimited_path,
            allow_http_error=True,
        )
        assert status == 401, "A retired unlimited-lifetime Digest nonce remained valid"
        assert "stale=true" in challenge

        zero_path = "/digest-zero/"
        zero_nonce, zero_opaque = fresh_digest_challenge(zero_path)
        assert digest_for(zero_nonce, zero_opaque, "00000001", zero_path) == 200
        status, _challenge = digest_for(
            zero_nonce, zero_opaque, "00000002", zero_path,
            allow_http_error=True,
        )
        assert status == 401, "AuthDigestNonceLifetime 0 accepted a reused nonce"

        # 4. Proxy HTTP + AJP + AJP fuzzer
        print("[4/7] HTTP proxy, AJP framing, and malformed AJP responses", flush=True)
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/proxy-http/hello") as resp:
            assert resp.read() == b"BACKEND_HTTP_OK"
        for path in ("acl-proxy", "acl-match"):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{http_port}/proxy-http/{path}")
                raise AssertionError(f"Expected proxy ACL to deny {path}")
            except urllib.error.HTTPError as error:
                assert error.code == 403
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/ajp/hello") as resp:
            assert resp.read() == b"AJP_OK"
        for bad_ajp in (
            "/ajp/fuzz-trunc", "/ajp/fuzz-oob", "/ajp/fuzz-underflow",
            "/ajp/fuzz-nullstring", "/ajp/fuzz-empty-frame",
        ):
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{http_port}{bad_ajp}", timeout=5
                ) as resp:
                    assert resp.status >= 500, (
                        f"Malformed AJP frame unexpectedly succeeded: {bad_ajp}"
                    )
                    body = resp.read()
                    assert len(body) < 1024, f"Unexpected large body on {bad_ajp}: {len(body)}"
            except urllib.error.HTTPError as error:
                assert error.code in (500, 502, 503), (
                    f"Unexpected HTTP status for {bad_ajp}: {error.code}"
                )
                assert len(error.read(1025)) <= 1024
            with urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}/ajp/hello", timeout=5
            ) as resp:
                assert resp.status == 200 and resp.read() == b"AJP_OK", (
                    f"AJP proxy did not recover after malformed frame {bad_ajp}"
                )

        # 5. Substitute, Autoindex, SSI, CGI HTTPoxy, DAV
        print("[5/7] Filters, autoindex, SSI, CGI environment, and DAV", flush=True)
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/sub/") as resp:
            assert resp.status == 200
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/sub-anchors/value.txt") as resp:
            assert resp.read() == b"start alpha-end"
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/sub-chain/chain.txt") as resp:
            assert resp.read() == b"beta example " * 2048 + b"\n"
        for _ in range(2):
            with urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}/proxy-http/sub-long", timeout=20
            ) as resp:
                body = resp.read()
                expected_body = b"B\n" * (600 * 1024)
                assert resp.status == 200 and len(body) == len(expected_body), (
                    "long proxy response did not complete successfully: "
                    f"status={resp.status}, bytes={len(body)}"
                )
                assert body == expected_body, (
                    "long proxy response was not fully transformed by SUBSTITUTE"
                )
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/sub/") as resp:
            assert resp.status == 200
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/autoindex/") as resp:
            assert b"Sample Title" in resp.read()
        mv_request = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/negotiation/mv.txt",
            headers={"Accept-Language": "en"},
        )
        with urllib.request.urlopen(mv_request) as resp:
            assert resp.status == 200 and resp.read() == b"MULTIVIEWS_EN_OK\n"
            mv_etag = resp.headers.get("ETag")
            assert mv_etag, "MultiViews response did not expose a validator"
        conditional_mv = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/negotiation/mv.txt",
            headers={"Accept-Language": "en", "If-None-Match": mv_etag},
        )
        try:
            urllib.request.urlopen(conditional_mv)
            raise AssertionError("matching MultiViews validator did not return 304")
        except urllib.error.HTTPError as error:
            assert error.code == 304, f"unexpected conditional MultiViews status: {error.code}"
        with urllib.request.urlopen(
            f"http://127.0.0.1:{http_port}/negotiation/map.var",
            timeout=10,
        ) as resp:
            assert resp.status == 200 and resp.read() == b"TYPEMAP_EN_OK\n"
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}/negotiation/denied.var",
                timeout=10,
            )
            raise AssertionError("denied type map was served")
        except urllib.error.HTTPError as error:
            assert error.code == 403, f"unexpected denied type map status: {error.code}"
            assert b"TYPEMAP_EN_OK" not in error.read()
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/ssi.shtml") as resp:
            assert b"SSI_INCLUDED_OK" in resp.read()
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/ssi-cgi.shtml") as resp:
            ssi_cgi_body = resp.read()
            assert b"SSI_CGI_EXECUTED" in ssi_cgi_body, (
                f"SSI CGI subrequest was not executed: {ssi_cgi_body[:200]!r}"
            )
            assert b"#!/bin/sh" not in ssi_cgi_body, "SSI CGI source was served as a file"
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/ssi-parent.shtml") as resp:
            assert b"survives" in resp.read(), "SSI subrequest environment was not preserved"
        with urllib.request.urlopen(
            f"http://127.0.0.1:{http_port}/ssi-loop.shtml", timeout=10
        ) as resp:
            assert len(resp.read()) < 16384, "Recursive SSI exceeded its bounded response"
        ssi_errors = open(os.path.join(work, "logs/error.log"), errors="replace").read()
        assert "SSI include nesting limit exceeded" in ssi_errors, (
            "Recursive SSI was not stopped at the configured nesting bound"
        )
        cgi_req = urllib.request.Request(f"http://127.0.0.1:{http_port}/cgi-bin/env.sh", headers={"Proxy": "http://evil:8080/"})
        with urllib.request.urlopen(cgi_req) as resp:
            assert b"HTTP_PROXY=UNSET" in resp.read()
        forwarded_req = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/cgi-bin/env.sh",
            headers={"X-Forwarded-For": "198.51.100.23"},
        )
        with urllib.request.urlopen(forwarded_req, timeout=10) as resp:
            forwarded_body = resp.read()
        assert b"REMOTE_ADDR=198.51.100.23" in forwarded_body, (
            f"mod_rpaf did not apply X-Forwarded-For from a trusted proxy: {forwarded_body!r}"
        )
        if mpm == "itk":
            expected_uid = www_data.pw_uid
            assert f"REMOTE_UID={expected_uid}".encode() in forwarded_body, (
                f"mpm-itk request ran under the wrong UID (expected {expected_uid}): "
                f"{forwarded_body!r}"
            )
            if not itk_same_user:
                nobody_req = urllib.request.Request(
                    f"http://127.0.0.2:{http_port}/cgi-bin/env.sh",
                    headers={"Host": "itk-nobody.local"},
                )
                with urllib.request.urlopen(nobody_req, timeout=10) as resp:
                    nobody_body = resp.read()
                nobody_uid = pwd.getpwnam("nobody").pw_uid
                assert f"REMOTE_UID={nobody_uid}".encode() in nobody_body, (
                    f"mpm-itk did not switch the dedicated test vhost to nobody "
                    f"(expected {nobody_uid}): {nobody_body!r}"
                )
        header_redos_req = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/header-redos.txt"
        )
        try:
            with urllib.request.urlopen(header_redos_req, timeout=10) as resp:
                redos_status, redos_body = resp.status, resp.read()
        except urllib.error.HTTPError as error:
            redos_status, redos_body = error.code, error.read()
        assert redos_status == 500, (
            f"Header edit ReDoS should fail closed with HTTP 500, got {redos_status}: {redos_body[:160]!r}"
        )
        assert b"HEADER_REDOS_BODY_MUST_NOT_LEAK" not in redos_body, (
            "Header edit ReDoS leaked the original response body"
        )
        for _ in range(32):
            with urllib.request.urlopen(
                f"http://127.0.0.1:{http_port}/cgi-bin/env.sh", timeout=10
            ) as resp:
                assert resp.status == 200 and b"HTTP_PROXY=" in resp.read()

        for regex_url in (
            f"/regex-denied/{regex_error_name}",
            f"/alias-denied/{regex_error_name}",
        ):
            regex_response = raw_http(
                http_port,
                f"GET {regex_url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode(),
            )
            assert b"500 Internal Server Error" in regex_response, f"regex failure fell through for {regex_url}: {regex_response[:160]}"
        remote_url = f"http://127.0.0.1:{backend_port}/remote/{regex_error_name}"
        remote_regex_response = raw_http(
            http_port,
            f"GET {remote_url} HTTP/1.1\r\nHost: 127.0.0.1:{backend_port}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert b"500 Internal Server Error" in remote_regex_response, f"ProxyRemoteMatch regex failure fell through: {remote_regex_response[:160]}"

        proxypass_url = f"/proxypass-denied/{regex_error_name}"
        proxypass_regex_response = raw_http(
            http_port,
            f"GET {proxypass_url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode(),
        )
        assert b"500 Internal Server Error" in proxypass_regex_response, (
            "ProxyPassMatch regex failure fell through: "
            f"{proxypass_regex_response[:160]}"
        )

        dav_r = raw_http(http_port, b"OPTIONS /dav/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in dav_r
        dav_pf = raw_http(http_port, b"PROPFIND /dav/ HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        assert b"207 Multi-Status" in dav_pf, f"DAV PROPFIND failed: {dav_pf[:160]}"
        dav_copy_denied = raw_http(
            http_port,
            f"COPY /dav/copy-source.txt HTTP/1.1\r\nHost: localhost\r\n"
            f"Destination: http://127.0.0.1:{http_port}/dav/copy-denied\r\n"
            "Overwrite: T\r\nConnection: close\r\n\r\n".encode(),
        )
        assert b"403 Forbidden" in dav_copy_denied, (
            f"DAV COPY to denied destination did not fail as expected: {dav_copy_denied[:160]}"
        )
        for body in (b"first", b"replacement"):
            dav_put = raw_http(
                http_port,
                f"PUT /dav/audit-write.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body,
            )
            assert b"200 OK" in dav_put or b"201 Created" in dav_put or b"204 No Content" in dav_put, f"DAV PUT failed: {dav_put[:160]}"
        with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/dav/audit-write.txt") as resp:
            assert resp.read() == b"replacement", "DAV PUT did not replace file contents"
        prop_body = (
            b'<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:audit">'
            b'<D:set><D:prop><X:state>ok</X:state></D:prop></D:set></D:propertyupdate>'
        )
        prop_patch = raw_http(
            http_port,
            f"PROPPATCH /dav/audit-write.txt HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/xml\r\nContent-Length: {len(prop_body)}\r\nConnection: close\r\n\r\n".encode()
            + prop_body,
        )
        assert b"207 Multi-Status" in prop_patch, f"DAV PROPPATCH failed: {prop_patch[:160]}"
        prop_find_body = b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
        prop_find = raw_http(
            http_port,
            f"PROPFIND /dav/audit-write.txt HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nContent-Type: application/xml\r\nContent-Length: {len(prop_find_body)}\r\nConnection: close\r\n\r\n".encode()
            + prop_find_body,
        )
        assert b"207 Multi-Status" in prop_find and b"urn:audit" in prop_find, f"DAV property round trip failed: {prop_find[:160]}"
        dav_delete = raw_http(http_port, b"DELETE /dav/audit-write.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        assert b"204 No Content" in dav_delete, f"DAV DELETE failed: {dav_delete[:160]}"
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

        # Expansion overflow must fail closed instead of dereferencing a NULL result.
        rewrite_request = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/rw-expand",
            headers={"X-Audit-Long": "x" * 7800},
        )
        try:
            with urllib.request.urlopen(rewrite_request, timeout=5) as resp:
                raise AssertionError(
                    f"oversized rewrite expansion unexpectedly returned {resp.status}"
                )
        except urllib.error.HTTPError as error:
            assert error.code == 500, f"rewrite expansion failed with HTTP {error.code}, expected 500"

        invalid_cookie_expiry = raw_http(
            http_port,
            b"GET /rw-cookie HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        assert b"200 OK" in invalid_cookie_expiry and b"audit=value" not in invalid_cookie_expiry, (
            f"mod_rewrite emitted a cookie with malformed expiry: {invalid_cookie_expiry[:240]!r}"
        )

        # 6. PCRE ReDoS limit check (ap_regexec must bail out quickly, not hang/crash)
        print("[6/7] PCRE regular expression time bound", flush=True)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/redos/" + ("a" * 30) + "!", timeout=5) as resp:
                assert resp.status in (200, 404)
        except urllib.error.HTTPError as e:
            assert e.code in (403, 404, 500)

        # 7. htcacheclean CVE-2026-130902 check (must refuse root without -u, succeed with -u www-data)
        print("[7/7] htcacheclean privilege checks and graceful shutdown", flush=True)
        htcc = os.path.join(prefix, "bin", "htcacheclean")
        if not os.path.exists(htcc):
            htcc = os.path.join(prefix, "sbin", "htcacheclean")
        if os.path.exists(htcc) and os.geteuid() == 0:
            htcc_env = cli_env.copy()
            # LSan cannot run its leak check after this helper drops privileges.
            # Keep ASan/UBSan active for the setuid paths.
            htcc_user_env = htcc_env.copy()
            asan_options = htcc_user_env.get("ASAN_OPTIONS", "")
            htcc_user_env["ASAN_OPTIONS"] = ":".join(
                [option for option in asan_options.split(":")
                 if option and not option.startswith("detect_leaks=")] + ["detect_leaks=0"]
            )

            cache_root = os.path.join(work, "htcacheclean-user")
            os.makedirs(cache_root, mode=0o755, exist_ok=True)
            os.chown(cache_root, www_data.pw_uid, www_data.pw_gid)
            r_root = subprocess.run([htcc, "-p", cache_root, "-l", "10M"], capture_output=True, env=htcc_env)
            assert_expected_failure(r_root, "htcacheclean should refuse running as root without -u")
            r_user = subprocess.run([htcc, "-p", cache_root, "-l", "10M", "-u", "www-data", "-D"], capture_output=True, env=htcc_user_env)
            assert r_user.returncode == 0, f"htcacheclean -u www-data failed: {r_user.stderr}"

            deep_cache = os.path.join(work, "htcacheclean-depth")
            os.makedirs(deep_cache, mode=0o755, exist_ok=True)
            current = deep_cache
            for depth in range(65):
                current = os.path.join(current, f"d{depth}.dir")
                os.mkdir(current, 0o755)
            deep_run = subprocess.run(
                [htcc, "-p", deep_cache, "-l", "10M", "-u", "www-data", "-r", "-D"],
                capture_output=True, env=htcc_user_env, cwd=deep_cache,
            )
            assert_expected_failure(deep_run, "htcacheclean should reject depth 65")
            assert b"directory nesting exceeds 64 levels" in deep_run.stderr, (
                "htcacheclean did not stop safely at depth 65: "
                f"returncode={deep_run.returncode}, stdout={deep_run.stdout!r}, "
                f"stderr={deep_run.stderr!r}"
            )

            # Exercise daemon mode in the ASan/UBSan prefork jobs. The
            # depth-65 foreground regression above still runs for every MPM;
            # avoid daemonizing the helper from TSan and ITK suites.
            if mpm == "prefork":
                daemon_env = {
                    **htcc_user_env,
                    "ASAN_OPTIONS": f"{htcc_user_env.get('ASAN_OPTIONS', '')}:log_path={work}/htcacheclean-asan",
                }
                daemon_start = subprocess.run(
                    [htcc, "-d", "1", "-p", deep_cache, "-l", "10M", "-u", "www-data"],
                    capture_output=True, env=daemon_env, timeout=5,
                )
                assert daemon_start.returncode == 0, (
                    "htcacheclean daemon failed to start: "
                    f"returncode={daemon_start.returncode}, "
                    f"stdout={daemon_start.stdout!r}, stderr={daemon_start.stderr!r}"
                )
                def running_daemons():
                    found = {}
                    for proc in os.scandir("/proc"):
                        if not proc.name.isdigit():
                            continue
                        try:
                            with open(os.path.join(proc.path, "cmdline"), "rb") as f:
                                argv = [arg for arg in f.read().split(b"\0") if arg]
                            if not argv or os.path.realpath(argv[0].decode()) != os.path.realpath(htcc):
                                continue
                            if b"-d" not in argv or deep_cache.encode() not in argv:
                                continue
                            with open(os.path.join(proc.path, "stat")) as f:
                                stat_line = f.read()
                            state = stat_line[stat_line.rfind(")") + 2]
                            found[int(proc.name)] = state
                        except (FileNotFoundError, PermissionError, ProcessLookupError, UnicodeDecodeError):
                            continue
                    return found

                daemon_pid = None
                daemon_state = None
                for _ in range(50):
                    daemons = running_daemons()
                    active = [(pid, state) for pid, state in daemons.items() if state != "Z"]
                    if active:
                        daemon_pid, daemon_state = active[-1]
                        break
                    time.sleep(0.1)
                assert daemon_pid is not None and daemon_state not in (None, "Z"), (
                    "htcacheclean daemon crashed while walking the depth-65 cache"
                )
                time.sleep(0.25)
                daemon_state = running_daemons().get(daemon_pid)
                assert daemon_state not in (None, "Z"), (
                    "htcacheclean daemon exited while processing the depth-65 cache"
                )
                os.kill(daemon_pid, signal.SIGTERM)
                for _ in range(20):
                    try:
                        with open(f"/proc/{daemon_pid}/stat") as f:
                            stat_line = f.read()
                        daemon_state = stat_line[stat_line.rfind(")") + 2]
                        if daemon_state == "Z":
                            break
                    except FileNotFoundError:
                        break
                    time.sleep(0.1)
                else:
                    os.kill(daemon_pid, signal.SIGKILL)
                    for _ in range(20):
                        try:
                            with open(f"/proc/{daemon_pid}/stat") as f:
                                stat_line = f.read()
                            daemon_state = stat_line[stat_line.rfind(")") + 2]
                            if daemon_state == "Z":
                                break
                        except FileNotFoundError:
                            break
                        time.sleep(0.1)
                for daemon_log in glob.glob(f"{work}/htcacheclean-asan.*"):
                    with open(daemon_log, errors="replace") as f:
                        daemon_log_text = f.read()
                    assert "ERROR: AddressSanitizer" not in daemon_log_text, (
                        f"htcacheclean daemon sanitizer error: {daemon_log_text[-1000:]}"
                    )

        if profile_tool == "heaptrack":
            print(
                "[heaptrack] single-process request profile; graceful reload "
                "coverage is excluded",
                flush=True,
            )
        else:
            try:
                with open(os.path.join(work, "logs/httpd.pid"), encoding="ascii") as pidfile:
                    graceful_target_pid = int(pidfile.read().strip())
                target_cmdline = open(
                    f"/proc/{graceful_target_pid}/cmdline", "rb"
                ).read().split(b"\0")
                target_argv = [arg.decode(errors="replace") for arg in target_cmdline if arg]
                target_pgid = os.getpgid(graceful_target_pid)
            except (OSError, ValueError) as error:
                raise AssertionError(
                    f"cannot identify the running httpd before graceful restart: {error}"
                ) from error

            old_generation = set()
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                try:
                    pid = int(entry)
                    with open(f"/proc/{pid}/stat") as stat_file:
                        stat_line = stat_file.read()
                    fields = stat_line[stat_line.rfind(")") + 2:].split()
                    if int(fields[1]) != graceful_target_pid:
                        continue
                    with open(f"/proc/{pid}/cmdline", "rb") as cmdline_file:
                        child_argv = [arg for arg in cmdline_file.read().split(b"\0") if arg]
                    child_args = [arg.decode(errors="replace") for arg in child_argv]
                    if child_args and argv_identifies_httpd(child_args):
                        old_generation.add(pid)
                except (OSError, ValueError, IndexError):
                    continue
            print(
                f"[shutdown-target] before graceful: test_pid={os.getpid()} "
                f"test_pgid={os.getpgrp()} httpd_pid={httpd_proc.pid} "
                f"pidfile_pid={graceful_target_pid} httpd_pgid={target_pgid} "
                f"old_generation={sorted(old_generation)} argv={target_argv!r}",
                flush=True,
            )
            if graceful_target_pid in (os.getpid(), os.getppid()):
                raise AssertionError(
                    f"httpd PidFile points to the test process or its parent: "
                    f"pidfile_pid={graceful_target_pid}, test_pid={os.getpid()}, "
                    f"test_ppid={os.getppid()}"
                )
            if not target_argv or not argv_identifies_httpd(target_argv):
                raise AssertionError(
                    f"httpd PidFile does not identify the test server: "
                    f"pidfile_pid={graceful_target_pid}, argv={target_argv!r}"
                )
            graceful = subprocess.run(
                [httpd_bin, "-f", conf_path, "-k", "graceful"],
                env=env_t, capture_output=True,
            )
            assert graceful.returncode == 0, (
                f"httpd graceful restart failed: {graceful.stderr}"
            )
            with open(os.path.join(work, "logs/httpd.pid"), encoding="ascii") as pidfile:
                restarted_parent_pid = int(pidfile.read().strip())
            assert restarted_parent_pid == graceful_target_pid, (
                "graceful restart changed the parent PID: "
                f"before={graceful_target_pid}, after={restarted_parent_pid}"
            )
            graceful_response = None
            for _ in range(20):
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{http_port}/index.html", timeout=2
                    ) as resp:
                        graceful_response = resp.read()
                    break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.25)
            assert graceful_response and b"HELLO_APACHE22_SAN" in graceful_response, (
                "httpd did not serve requests after graceful restart"
            )
            old_workers = set(old_generation)
            generation_deadline = time.monotonic() + 30
            while old_workers and time.monotonic() < generation_deadline:
                for pid in list(old_workers):
                    try:
                        with open(f"/proc/{pid}/stat") as stat_file:
                            stat_line = stat_file.read()
                        if stat_line[stat_line.rfind(")") + 2] == "Z":
                            old_workers.remove(pid)
                    except (OSError, IndexError):
                        old_workers.discard(pid)
                if old_workers:
                    time.sleep(0.25)
            assert not old_workers, (
                "old httpd generation did not exit after graceful restart: "
                f"parent={graceful_target_pid}, pids={sorted(old_workers)}"
            )
            with urllib.request.urlopen(
                f"https://127.0.0.1:{https_port}/index.html", context=ctx, timeout=5
            ) as resp:
                assert b"HELLO_APACHE22_SAN" in resp.read(), (
                    "HTTPS session-cache request failed after graceful restart"
                )

        # Stop the current server from its PidFile: a prefork graceful restart
        # may have replaced the original foreground process.
        stop_timed_out = False
        stop_failed = False
        stop_stdout_path = os.path.join(work, "httpd-stop.stdout")
        stop_stderr_path = os.path.join(work, "httpd-stop.stderr")
        stop_cmd = [httpd_bin, "-f", conf_path, "-k", "stop"]
        shutdown_started = time.monotonic()
        stop_started = shutdown_started
        pidfile_path = os.path.join(work, "logs/httpd.pid")
        stop_target_pid = None
        try:
            with open(pidfile_path, encoding="ascii") as pidfile:
                stop_target_pid = int(pidfile.read().strip())
        except (OSError, ValueError):
            pass
        if stop_target_pid is not None:
            try:
                stop_cmdline = open(
                    f"/proc/{stop_target_pid}/cmdline", "rb"
                ).read().split(b"\0")
                stop_argv = [arg.decode(errors="replace") for arg in stop_cmdline if arg]
                stop_pgid = os.getpgid(stop_target_pid)
            except OSError as error:
                raise AssertionError(
                    f"httpd PidFile target disappeared before stop: "
                    f"pid={stop_target_pid}: {error}"
                ) from error
            print(
                f"[shutdown-target] before stop: test_pid={os.getpid()} "
                f"test_pgid={os.getpgrp()} httpd_pid={httpd_proc.pid} "
                f"pidfile_pid={stop_target_pid} httpd_pgid={stop_pgid} "
                f"argv={stop_argv!r}",
                flush=True,
            )
            if stop_target_pid in (os.getpid(), os.getppid()):
                raise AssertionError(
                    f"httpd PidFile points to the test process or its parent: "
                    f"pidfile_pid={stop_target_pid}, test_pid={os.getpid()}, "
                    f"test_ppid={os.getppid()}"
                )
            if not stop_argv or not argv_identifies_httpd(stop_argv):
                raise AssertionError(
                    f"httpd PidFile does not identify the test server: "
                    f"pidfile_pid={stop_target_pid}, argv={stop_argv!r}"
                )
        try:
            stop = subprocess.run(
                ["timeout", "--signal=TERM", "--kill-after=3s", "10s"] + stop_cmd,
                env=env_t, capture_output=True, timeout=15,
            )
        except subprocess.TimeoutExpired as stop_error:
            stop_timed_out = True
            stop = None
            stop_stdout = stop_error.stdout or b""
            stop_stderr = stop_error.stderr or b""
            print("[cleanup] timed out waiting for httpd -k stop wrapper", flush=True)
        else:
            stop_stdout = stop.stdout
            stop_stderr = stop.stderr
        stop_elapsed = time.monotonic() - stop_started
        with open(stop_stdout_path, "wb") as stop_out:
            stop_out.write(stop_stdout)
        with open(stop_stderr_path, "wb") as stop_err:
            stop_err.write(stop_stderr)
        if stop is not None and stop.returncode in (124, 137):
            stop_timed_out = True
            print(f"[cleanup] httpd -k stop timed out (timeout exit={stop.returncode})", flush=True)
        elif stop is not None and stop.returncode != 0:
            stop_failed = True
        if mpm == "itk":
            print(
                f"[cleanup] httpd -k stop returncode="
                f"{None if stop is None else stop.returncode} "
                f"elapsed={stop_elapsed:.3f}s "
                f"stdout={stop_stdout.decode(errors='replace')[-2000:]!r} "
                f"stderr={stop_stderr.decode(errors='replace')[-2000:]!r}",
                flush=True,
            )
        if stop_timed_out or (stop is not None and stop.returncode != 0):
            print("=== httpd -k stop stdout/stderr ===", flush=True)
            print(stop_stdout.decode(errors="replace")[-4000:], flush=True)
            print(stop_stderr.decode(errors="replace")[-4000:], flush=True)
        if (stop_timed_out or (stop is not None and stop.returncode != 0)) and httpd_proc.poll() is None:
            httpd_proc.terminate()
        try:
            shutdown_timeout = 90 if slow_run else (20 if mpm == "itk" else 10)
            httpd_proc.wait(timeout=shutdown_timeout)
        except subprocess.TimeoutExpired as timeout_error:
            server_timeout_elapsed = time.monotonic() - shutdown_started
            if mpm == "itk":
                # Keep the whole isolated server session so shutdown failures
                # show whether the parent, ITK workers, or RewriteMap helpers
                # remain alive, along with their signal dispositions.
                process_parents = {}
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    try:
                        with open(f"/proc/{entry}/stat") as stat_file:
                            stat_line = stat_file.read()
                        fields = stat_line[stat_line.rfind(")") + 2:].split()
                        process_parents.setdefault(int(fields[1]), []).append(int(entry))
                    except (OSError, ValueError, IndexError):
                        continue
                tracked_pids = [os.getpid()]
                index = 0
                while index < len(tracked_pids) and len(tracked_pids) < 64:
                    tracked_pids.extend(process_parents.get(tracked_pids[index], []))
                    index += 1
                tracked_pids = list(dict.fromkeys(tracked_pids))
                tracked_pids = tracked_pids[:64]
                session_pids = []
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    try:
                        with open(f"/proc/{entry}/stat") as stat_file:
                            stat_line = stat_file.read()
                        fields = stat_line[stat_line.rfind(")") + 2:].split()
                        if int(fields[3]) == httpd_proc.pid:
                            session_pids.append(int(entry))
                    except (OSError, ValueError, IndexError):
                        continue
                all_tracked_pids = list(dict.fromkeys(tracked_pids + session_pids))
                omitted_pids = max(0, len(all_tracked_pids) - 64)
                all_tracked_pids.sort()
                all_tracked_pids = all_tracked_pids[:64]
                ps = subprocess.run(
                    ["ps", "-o", "pid,ppid,pgrp,sid,stat,wchan:32,cmd", "-p",
                     ",".join(str(pid) for pid in all_tracked_pids)],
                    env=env_t, capture_output=True, text=True, timeout=5,
                )
                print("=== ITK shutdown process state ===", flush=True)
                print(ps.stdout[-8000:], flush=True)
                if omitted_pids:
                    print(f"omitted_session_processes={omitted_pids}", flush=True)
                print(
                    "=== ITK shutdown signal target === "
                    f"harness_pid={httpd_proc.pid} "
                    f"pidfile_pid={stop_target_pid} "
                    f"stop_returncode={None if stop is None else stop.returncode}",
                    flush=True,
                )
                for pid in all_tracked_pids:
                    try:
                        with open(f"/proc/{pid}/status") as status_file:
                            status_fields = {
                                line.split(":", 1)[0]: line.split(":", 1)[1].strip()
                                for line in status_file if ":" in line
                            }
                        print(
                            f"pid={pid} SigPnd={status_fields.get('SigPnd', '?')} "
                            f"ShdPnd={status_fields.get('ShdPnd', '?')} "
                            f"SigBlk={status_fields.get('SigBlk', '?')} "
                            f"SigIgn={status_fields.get('SigIgn', '?')} "
                            f"SigCgt={status_fields.get('SigCgt', '?')}",
                            flush=True,
                        )
                    except (OSError, IndexError):
                        print(f"pid={pid} no longer exists", flush=True)
                print("=== httpd -k stop stdout ===", flush=True)
                print(stop_stdout.decode(errors="replace")[-4000:], flush=True)
                print("=== httpd -k stop stderr ===", flush=True)
                print(stop_stderr.decode(errors="replace")[-4000:], flush=True)
                try:
                    with open(os.path.join(work, "logs/error.log"), errors="replace") as error_log:
                        error_lines = error_log.readlines()
                    relevant = [
                        line for line in error_lines
                        if "caught SIGTERM" in line
                        or "still did not exit, sending a SIGTERM" in line
                        or "still did not exit, sending a SIGKILL" in line
                        or "could not make child process" in line
                    ]
                    print(f"=== ITK shutdown escalation log: {relevant!r} ===", flush=True)
                except OSError as error:
                    print(f"could not read ITK error log: {error}", flush=True)
            if profile_tool == "heaptrack":
                try:
                    os.killpg(httpd_proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                httpd_proc.wait()
                httpd_stdout_file.flush()
                httpd_stderr_file.flush()
                stdout_out = open(httpd_stdout_path, "rb").read()
                stderr_out = open(httpd_stderr_path, "rb").read()
                raise AssertionError(
                    "Heaptrack did not finish after httpd shutdown; "
                    f"stdout tail: {stdout_out.decode(errors='replace')[-2000:]}\n"
                    f"stderr tail: {stderr_out.decode(errors='replace')[-4000:]}"
                ) from timeout_error
            httpd_proc.kill()
            httpd_proc.wait()
            httpd_stdout_file.flush()
            httpd_stderr_file.flush()
            stdout_out = open(httpd_stdout_path, "rb").read()
            stderr_out = open(httpd_stderr_path, "rb").read()
            raise AssertionError(
                "httpd did not exit within its shutdown deadline after -k stop; "
                f"stop elapsed={stop_elapsed:.3f}s, server elapsed="
                f"{server_timeout_elapsed:.3f}s\n"
                f"stdout tail: {stdout_out.decode(errors='replace')[-2000:]}\n"
                f"stderr tail: {stderr_out.decode(errors='replace')[-4000:]}"
            ) from timeout_error

        server_elapsed = time.monotonic() - shutdown_started
        if mpm == "itk":
            error_log_text = open(os.path.join(work, "logs/error.log"), errors="replace").read()
            shutdown_lines = [
                line for line in error_log_text.splitlines()
                if "caught SIGTERM" in line
                or "still did not exit, sending a SIGTERM" in line
                or "still did not exit, sending a SIGKILL" in line
                or "could not make child process" in line
            ]
            print(
                f"[cleanup] foreground httpd exit elapsed={server_elapsed:.3f}s; "
                f"shutdown escalation log={shutdown_lines!r}", flush=True,
            )

        httpd_stdout_file.flush()
        httpd_stderr_file.flush()
        stdout_out = open(httpd_stdout_path, "rb").read()
        stderr_out = open(httpd_stderr_path, "rb").read()

        if stop_timed_out or stop_failed:
            detail = "exceeded its 10 second timeout" if stop_timed_out else f"failed with exit {stop.returncode}"
            raise AssertionError(f"httpd -k stop {detail}; see diagnostics above")

        # Exercise the prefork single-Listen shutdown path after the main
        # multi-listener suite has released its sockets.
        mpm_info = subprocess.run([httpd_bin, "-V"], env=env_t,
                                  capture_output=True, text=True, check=True)
        if "server mpm:     prefork" in mpm_info.stdout.lower():
            single_listen_conf = os.path.join(work, "single-listen.conf")
            with open(conf_path, "r") as source:
                single_conf = re.sub(r"(?m)^Listen\s+.*(?:\n|$)", "", source.read())
            with open(single_listen_conf, "w") as target:
                target.write(single_conf)
                target.write("\nListen 127.0.0.1:%d\n" % http_port)
            single_listen = subprocess.Popen(
                [httpd_bin, "-f", single_listen_conf, "-DFOREGROUND"],
                env=env_t, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            single_listen_ready = False
            for _ in range(80 if slow_run else 30):
                if single_listen.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", http_port), timeout=0.25):
                        single_listen_ready = True
                        break
                except OSError:
                    time.sleep(0.25 if slow_run else 0.1)
            if not single_listen_ready or single_listen.poll() is not None:
                if single_listen.poll() is None:
                    single_listen.kill()
                    single_listen.communicate()
                raise AssertionError("prefork did not start with one Listen directive")
            single_listen.terminate()
            try:
                _, single_stderr = single_listen.communicate(
                    timeout=30 if slow_run else 8
                )
            except subprocess.TimeoutExpired:
                single_listen.kill()
                single_listen.communicate()
                raise AssertionError("prefork did not terminate with a single Listen directive")
            single_err_text = single_stderr.decode(errors="replace")
            if any(marker in single_err_text for marker in (
                    "ERROR: AddressSanitizer", "ERROR: LeakSanitizer",
                    "runtime error:", "Invalid read", "Invalid write")):
                raise AssertionError("sanitizer error during single-Listen shutdown: "
                                     + single_err_text[-4000:])
        err_log = open(os.path.join(work, "logs/error.log"), errors="replace").read()
        combined = (
            err_log
            + "\n=== stdout ===\n"
            + stdout_out.decode(errors="replace")
            + "\n=== stderr ===\n"
            + stderr_out.decode(errors="replace")
        )
        for marker in ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer", "runtime error:", "WARNING: ThreadSanitizer", "Invalid read", "Invalid write", "Conditional jump or move depends on uninitialised value"):
            if marker in combined:
                print(combined)
                raise AssertionError(f"Sanitizer error detected: {marker}")
        if use_valgrind and httpd_proc.returncode not in (0, -15):
            print(combined)
            raise AssertionError(f"Valgrind exited with code {httpd_proc.returncode}")
        if profile_tool == "heaptrack" and httpd_proc.returncode != 0:
            print(combined)
            raise AssertionError(
                f"Heaptrack exited with code {httpd_proc.returncode}: {combined[-6000:]}"
            )

        if use_valgrind:
            vg_logs = sorted(glob.glob(os.path.join(vg_dir, "valgrind-*.log")))
            print(f"Valgrind process logs: {len(vg_logs)} files in {vg_dir}", flush=True)
            worker_log = os.path.join(work, "logs/worker-pids.log")
            request_pids = set(open(worker_log, errors="replace").read().split()) if os.path.exists(worker_log) else set()
            vg_pids = {os.path.basename(path).removeprefix("valgrind-").removesuffix(".log")
                       for path in vg_logs}
            observed = request_pids & vg_pids
            print(f"Valgrind logs for request-serving PIDs: {len(observed)}", flush=True)
            if len(observed) < 2:
                raise AssertionError(
                    "Valgrind did not produce reports for at least two prefork request workers; "
                    f"request PIDs={sorted(request_pids)}, report PIDs={sorted(vg_pids)}"
                )
            reports = []
            incomplete_auxiliary = 0
            for path in vg_logs:
                content = open(path, errors="replace").read()
                pid = os.path.basename(path).removeprefix("valgrind-").removesuffix(".log")
                if any(marker in content for marker in (
                        "Invalid read", "Invalid write", "Invalid jump", "Invalid free",
                        "Use of uninitialised value", "Conditional jump or move depends on uninitialised")):
                    reports.append((path, "Memcheck error marker"))
                summary = re.findall(r"ERROR SUMMARY:.*", content)
                if summary:
                    reports.extend((path, line) for line in summary if not re.search(r":\s+0\s+errors", line))
                elif pid in request_pids:
                    reports.append((path, "request-serving process report is incomplete (missing ERROR SUMMARY)"))
                else:
                    # Forked helper processes can exit before Memcheck writes its final
                    # summary. Their logs still remain checked above for explicit errors;
                    # require complete summaries from every process known to have served
                    # an HTTP request, where leak/error accounting matters.
                    incomplete_auxiliary += 1
            if reports:
                raise AssertionError("Valgrind reported errors: " + repr(reports[:20]))
            complete_request_reports = sum(
                1 for path in vg_logs
                if os.path.basename(path).removeprefix("valgrind-").removesuffix(".log") in request_pids
                and re.search(r"ERROR SUMMARY:.*:\s+0\s+errors", open(path, errors="replace").read())
            )
            print(
                "Valgrind Memcheck: zero errors across all process logs; "
                f"{complete_request_reports} request-serving reports complete, "
                f"{incomplete_auxiliary} auxiliary process logs lacked a final summary",
                flush=True,
            )
        if profile_tool:
            files = sorted(glob.glob(os.path.join(profile_dir, "*")))
            if not files:
                raise AssertionError(f"{profile_tool} produced no profile artifacts in {profile_dir}")
            empty_files = [path for path in files if os.path.getsize(path) == 0]
            if profile_tool == "heaptrack" and empty_files:
                raise AssertionError(
                    "Heaptrack produced empty profile artifacts: "
                    + ", ".join(empty_files)
                    + "\n"
                    + stderr_out.decode(errors="replace")[-4000:]
                )
            print(f"{profile_tool} profile artifacts: {len(files)} files in {profile_dir}", flush=True)

        print(f"ALL_SANITIZER_TESTS_PASSED ({prefix})")
    except Exception:
        err_p = os.path.join(work, "logs/error.log")
        if os.path.exists(err_p):
            print("=== HTTPD ERROR_LOG ===")
            # TSan reports two complete access stacks; keep enough context to
            # retain both when a race is reported during a concurrent test.
            print(open(err_p, errors="replace").read()[-16000:])
        if httpd_proc:
            httpd_proc.terminate()
            try:
                httpd_proc.wait(timeout=3)
                if os.path.exists(httpd_stderr_path):
                    with open(httpd_stderr_path, "rb") as stderr_file:
                        se = stderr_file.read()
                else:
                    se = b""
                print("=== HTTPD STDERR ===")
                print(se.decode(errors="replace")[-4000:])
            except Exception:
                pass
        raise
    finally:
        if httpd_proc and httpd_proc.poll() is None:
            httpd_proc.kill()
            httpd_proc.wait()
        if httpd_proc:
            httpd_stdout_file.close()
            httpd_stderr_file.close()
        ajp_srv.stop()
        backend_srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", required=True)
    ap.add_argument("--valgrind", action="store_true")
    ap.add_argument("--mpm", choices=("prefork", "worker", "event", "itk"), default="prefork")
    ap.add_argument("--session-cache", choices=("dbm", "shmcb"), default="dbm")
    ap.add_argument("--openssl-bin", default="/opt/san-static/openssl/bin/openssl",
                    help="OpenSSL CLI used by the CRLDP test")
    ap.add_argument("--valgrind-log-dir", default="",
                    help="directory for per-process Valgrind logs (retained for CI artifacts)")
    ap.add_argument("--profile-tool", choices=("massif", "heaptrack"), default="",
                    help="run the HTTP test suite under an allocation profiler")
    ap.add_argument("--profile-output-dir", default="",
                    help="directory for Massif or heaptrack artifacts")
    ap.add_argument("--itk-same-user", action="store_true",
                    help="run ITK requests without changing UID, allowing LeakSanitizer")
    args = ap.parse_args()
    run_tests(args.prefix, use_valgrind=args.valgrind, mpm=args.mpm,
              session_cache=args.session_cache, openssl_bin=args.openssl_bin,
              valgrind_log_dir=args.valgrind_log_dir,
              profile_tool=args.profile_tool, profile_output_dir=args.profile_output_dir,
              itk_same_user=args.itk_same_user)
