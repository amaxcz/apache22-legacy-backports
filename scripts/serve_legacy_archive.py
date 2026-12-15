#!/usr/bin/env python3
"""Verify frozen archive metadata and serve it to debootstrap and legacy APT."""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, build_opener


ARCHIVES = {
    "wheezy": (
        "debian",
        {
            "debian": "https://archive.debian.org/debian",
            "debian-security": "https://archive.debian.org/debian-security",
        },
        (
            ("debian", "wheezy",
             "bf3b1df44c6b8a752c270c22b0057af6fcb301b814f9c594e249f86ccaec6a63",
             "A1BD8E9D78F7FE5C3E65D8AF8B48AD6246925553"),
            ("debian-security", "wheezy/updates",
             "a52b27ca2ac5b0b2bdbbae2444ca857c819b0116120df40dba2ee45d949381bd",
             "D21169141CECD440F2EB8DDA9D6D8F6BC857C906"),
        ),
    ),
    "precise": (
        "ubuntu",
        {"ubuntu": "https://old-releases.ubuntu.com/ubuntu"},
        (
            ("ubuntu", "precise",
             "a4af9f32df50f306923e6191b26c46e8cd01b787506c51864795d0d8d6edda6f",
             "630239CC130E1A7FD81A27B140976EAF437D05B5"),
            ("ubuntu", "precise-updates",
             "6f2a79215e2288131f2be08511acf47c16154b0444ee4788c787b759669fac5c",
             "630239CC130E1A7FD81A27B140976EAF437D05B5"),
            ("ubuntu", "precise-security",
             "f1153e71eb37e59f7cec4509cee3d6754fead26f0617d5b12f0de53d13fc2d7c",
             "630239CC130E1A7FD81A27B140976EAF437D05B5"),
        ),
    ),
}


class HTTPSOnlyRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, message, headers, new_url):
        if urlsplit(new_url).scheme != "https":
            raise URLError("archive redirected away from HTTPS")
        return super().redirect_request(req, fp, code, message, headers, new_url)


def request(url):
    return build_opener(HTTPSOnlyRedirect()).open(url, timeout=30)


def verify_release(root, base, expected_hash, signer, verify_cmd):
    release = root / "Release"
    sig = root / "Release.gpg"
    with request(base + "/Release") as response:
        release.write_bytes(response.read())
    with request(base + "/Release.gpg") as response:
        sig.write_bytes(response.read())
    if sha256(release.read_bytes()).hexdigest() != expected_hash:
        raise ValueError(f"{base}/Release differs from the frozen snapshot")

    checked = subprocess.run(
        [*verify_cmd, "--verify", sig, release], capture_output=True, text=True
    )
    good = False
    for line in checked.stdout.splitlines():
        terms = line.split()
        if len(terms) > 2 and terms[:2] == ["[GNUPG:]", "VALIDSIG"]:
            good |= terms[2] == signer
        if len(terms) > 2 and terms[:2] == ["[GNUPG:]", "REVKEYSIG"] and terms[2] == signer[-16:]:
            raise ValueError(f"{base}/Release was signed with a revoked key")
    if not good:
        raise ValueError(f"{base}/Release lacks a valid signature from {signer}: "
                         f"{checked.stderr.strip()}")


def serve(args, scratch):
    distro, mirrors, releases = ARCHIVES[args.suite]
    signing_home = scratch / "sign"
    verifier_home = scratch / "verify"
    signing_home.mkdir(mode=0o700)
    verifier_home.mkdir(mode=0o700)
    gpg = ["gpg", "--no-options", "--batch"]
    verify_cmd = [*gpg, "--homedir", verifier_home, "--no-default-keyring",
                  "--allow-weak-digest-algos", "--status-fd=1"]
    for keyring in args.keyring or (
        f"/usr/share/keyrings/{distro}-archive-keyring.gpg",
        f"/usr/share/keyrings/{distro}-archive-removed-keys.gpg",
    ):
        if Path(keyring).is_file():
            verify_cmd.extend(("--keyring", keyring))
    sign_cmd = [*gpg, "--homedir", signing_home]
    subprocess.run([*sign_cmd, "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-generate-key", "Apache22 CI historical APT", "rsa2048",
                    "sign", "1d"], check=True)

    for mirror, suite, digest, signer in releases:
        path = f"/{mirror}/dists/{suite}"
        root = scratch / path.lstrip("/")
        root.mkdir(parents=True)
        verify_release(root, mirrors[mirror] + f"/dists/{suite}", digest, signer,
                       verify_cmd)
        subprocess.run([*sign_cmd, "--digest-algo", "SHA256", "--yes", "--armor",
                        "--output", root / "Release.gpg", "--detach-sign",
                        root / "Release"], check=True)

    allowed_indexes = tuple(f"/{mirror}/dists/{suite}/"
                            for mirror, suite, _, _ in releases)

    class ArchiveHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/ready":
                self.send_response(204)
                self.end_headers()
                return
            decoded = unquote(self.path)
            if (not re.fullmatch(r"/[0-9A-Za-z_./+~-]+", decoded) or
                    any(part in ("", ".", "..") for part in decoded[1:].split("/"))):
                self.send_error(404)
                return
            mirror, _, path = decoded[1:].partition("/")
            if mirror not in mirrors or not path:
                self.send_error(404)
                return
            local = scratch / decoded[1:]
            if decoded.startswith(allowed_indexes):
                if local.name in ("Release", "Release.gpg") and local.is_file():
                    data = local.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if local.name.startswith(("InRelease", "Release")):
                    self.send_error(404)
                    return
            elif not path.startswith("pool/") or not path.endswith(".deb"):
                self.send_error(404)
                return
            try:
                upstream = request(mirrors[mirror] + "/" + path)
            except HTTPError as exc:
                self.send_error(exc.code)
                return
            except (URLError, TimeoutError):
                self.send_error(502)
                return
            with upstream:
                self.send_response(200)
                if size := upstream.headers.get("Content-Length"):
                    self.send_header("Content-Length", size)
                self.end_headers()
                shutil.copyfileobj(upstream, self.wfile)

    def exit_after_cleanup(signum, frame):
        # Raising in the main serve_forever thread unwinds both context
        # managers, including TemporaryDirectory and the HTTP server socket.
        raise SystemExit(128 + signum)

    with ThreadingHTTPServer(("127.0.0.1", args.port), ArchiveHandler) as server:
        args.public_key.write_bytes(subprocess.check_output([*sign_cmd, "--export"]))
        signal.signal(signal.SIGTERM, exit_after_cleanup)
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=ARCHIVES)
    parser.add_argument("public_key", type=Path)
    parser.add_argument("--port", type=int, default=17822)
    parser.add_argument("--keyring", action="append")
    with TemporaryDirectory(prefix="apache22-archive-") as directory:
        serve(parser.parse_args(), Path(directory))


if __name__ == "__main__":
    main()
