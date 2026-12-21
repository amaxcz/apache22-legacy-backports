#!/usr/bin/env python3
"""Generate a classic Debian/Ubuntu APT repository (``pool/`` + ``dists/``) in pure Python.

Reads ``.deb`` packages from one or more input directories, keeps the newest
``apt.keep_versions`` builds per package, builds ``pool/`` and ``dists/`` for
all configured architectures (including ``all``), optionally signs ``Release``
with GPG, and renders ``index.html`` and ``releases.json`` for GitHub Pages.
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime
import email.utils
import gzip
import hashlib
import re
import html
import json
import logging
import lzma
import os
import pathlib
import shutil
import subprocess
import sys
import time
import tempfile
from typing import Optional

import deb_utils
from deb_utils import (
    AptConfig,
    CHUNK_SIZE,
    RepackError,
    RepoConfig,
    deb_version_gt,
    load_config,
    read_deb_control,
    sha256_file,
)

__version__ = "2026.12.02.1314"
LOG = logging.getLogger("apt_repo")

CONTROL_FIELD_ORDER = (
    "Package",
    "Version",
    "Architecture",
    "Maintainer",
    "Installed-Size",
    "Depends",
    "Recommends",
    "Suggests",
    "Conflicts",
    "Breaks",
    "Replaces",
    "Provides",
    "Enhances",
    "Section",
    "Priority",
    "Homepage",
    "Description",
)


@dataclasses.dataclass(frozen=True)
class IndexedPackage:
    """Metadata for a single ``.deb`` included in the APT repository."""

    source_path: pathlib.Path
    control: dict[str, str]
    pool_relpath: str
    size: int
    md5: str
    sha1: str
    sha256: str


def _hash_file_all(path: pathlib.Path) -> tuple[int, str, str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def _format_stanza(pkg: IndexedPackage) -> str:
    lines: list[str] = []
    seen: set[str] = set()
    for key in CONTROL_FIELD_ORDER:
        if key in pkg.control:
            lines.append(f"{key}: {pkg.control[key]}")
            seen.add(key)
    for key, val in pkg.control.items():
        if key not in seen and key not in ("Filename", "Size", "MD5sum", "SHA1", "SHA256"):
            lines.append(f"{key}: {val}")
    lines.append(f"Filename: {pkg.pool_relpath}")
    lines.append(f"Size: {pkg.size}")
    lines.append(f"MD5sum: {pkg.md5}")
    lines.append(f"SHA1: {pkg.sha1}")
    lines.append(f"SHA256: {pkg.sha256}")
    return "\n".join(lines) + "\n"


def collect_packages(
    input_dirs: list[pathlib.Path],
    component: str,
    keep_versions: int,
) -> list[tuple[pathlib.Path, dict[str, str]]]:
    """Collect, deduplicate, and prune ``.deb`` files by newest Debian version."""
    by_key: dict[tuple[str, str, str], tuple[pathlib.Path, dict[str, str]]] = {}
    for d in input_dirs:
        if not d.exists():
            continue
        for deb in sorted(d.rglob("*.deb")):
            ctrl = read_deb_control(deb)
            name = ctrl.get("Package", "")
            ver = ctrl.get("Version", "")
            arch = ctrl.get("Architecture", "all")
            if not name or not ver:
                continue
            key = (name, ver, arch)
            if key not in by_key:
                by_key[key] = (deb, ctrl)

    by_pkg: dict[tuple[str, str], list[tuple[pathlib.Path, dict[str, str]]]] = {}
    for (name, _, arch), item in by_key.items():
        by_pkg.setdefault((name, arch), []).append(item)

    selected: list[tuple[pathlib.Path, dict[str, str]]] = []
    for (_, _), items in sorted(by_pkg.items()):
        # Sort newest first via insertion-style comparison using deb_version_gt.
        ordered: list[tuple[pathlib.Path, dict[str, str]]] = []
        for item in items:
            ver = item[1]["Version"]
            inserted = False
            for idx, existing in enumerate(ordered):
                if deb_version_gt(ver, existing[1]["Version"]):
                    ordered.insert(idx, item)
                    inserted = True
                    break
            if not inserted:
                ordered.append(item)
        selected.extend(ordered[: max(1, keep_versions)])

    return selected


def _pool_relpath(component: str, pkg_name: str, filename: str) -> str:
    prefix = pkg_name[0] if pkg_name else "_"
    return f"pool/{component}/{prefix}/{pkg_name}/{filename}"


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def _render_favicon_svg() -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">\n'
        '  <rect width="64" height="64" rx="14" fill="#0f172a"/>\n'
        '  <path d="M32 10L50 18V31C50 42.5 42.2 51.8 32 55C21.8 51.8 14 42.5 14 31V18L32 10Z" '
        'stroke="#38bdf8" stroke-width="3.5" stroke-linejoin="round"/>\n'
        '  <path d="M24 32L30 38L41 26" stroke="#34d399" stroke-width="4" '
        'stroke-linecap="round" stroke-linejoin="round"/>\n'
        "</svg>\n"
    )


def _render_discovery_files(
    apt: AptConfig,
    suite_packages: dict[str, list[IndexedPackage]],
    key_meta: dict[str, str],
    now_iso: str,
) -> tuple[str, str, str]:
    base_url = apt.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    http_url = f"http://{host_part}" if host_part else base_url
    https_url = f"https://{host_part}" if host_part else base_url

    fp = key_meta.get("fingerprint", "")
    key_gpg_sha = key_meta.get("key_gpg_sha256", "")
    key_asc_sha = key_meta.get("key_asc_sha256", "")

    pkg_lines = []
    for suite, pkgs in suite_packages.items():
        for p in pkgs:
            pkg_lines.append(
                f"- [{suite}] {p.control['Package']} ({p.control['Version']}, {p.control.get('Architecture', 'all')}, "
                f"{p.size} bytes): {https_url}/{p.pool_relpath} | sha256={p.sha256}"
            )

    homepage_clean = apt.homepage.rstrip("/")
    llms_lines = [
        f"# {apt.label}",
        "",
        "> Security backports and statically linked dependency updates for Apache HTTP Server 2.2.22 on Debian 7 Wheezy and Ubuntu 12.04 Precise.",
        "",
        "### Key Facts",
        f"- Suites: {', '.join(suite_packages.keys())} (component: {apt.component}, architectures: {', '.join(apt.architectures)}).",
        "- ABI invariant: MODULE_MAGIC_NUMBER_MAJOR = 20051115 and unchanged struct request_rec layout (compatible with prebuilt libapache2-mod-php5).",
        "- Static embedded libraries: OpenSSL 1.1.1zh, PCRE 8.45, zlib 1.4, Expat 2.11.0 (compiled with -fvisibility=hidden, SSP, _FORTIFY_SOURCE=2, Full RELRO).",
        "- Packages: apache2, apache2-mpm-{prefork,worker,event,itk}, apache2.2-bin, apache2.2-common, apache2-utils, apache2-suexec*, apache2-dbg, apache2-prefork-dev, apache2-threaded-dev, libapr1, libaprutil1*, libapache2-mod-rpaf.",
        f"- HTTPS endpoint: {https_url}/",
        f"- Plain HTTP endpoint: {http_url}/",
        f"- Source code & documentation: {apt.homepage}",
        f"- Security / CVE matrix (HTML & CSV): {https_url}/security/ ({https_url}/security.csv)",
        f"- Machine-readable release manifest: {https_url}/releases.json",
        *(
            [
                f"- OpenPGP RSA-4096 fingerprint: {fp}",
                f"- key.gpg SHA-256: {key_gpg_sha}",
                f"- key.asc SHA-256: {key_asc_sha}",
            ]
            if fp or key_gpg_sha
            else []
        ),
        f"- Last repository build: {now_iso}",
        "",
        "### Published Packages",
        *pkg_lines,
        "",
        "## Resources",
        "",
        f"- [Project website]({https_url}/)",
        f"- [Security report]({https_url}/security/)",
        f"- [GitHub repository]({homepage_clean})",
        f"- [MIT License]({homepage_clean}/blob/main/LICENSE)",
        *([f"- [More projects]({apt.portal_url})"] if apt.portal_url else []),
        "",
    ]
    robots_txt = (
        "User-agent: *\n"
        "Content-Signal: ai-train=yes, search=yes, ai-input=yes\n"
        "Allow: /\n"
        f"Sitemap: {https_url}/sitemap.xml\n"
    )
    sitemap_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{html.escape(https_url)}/</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/security/</loc><lastmod>{now_iso}</lastmod></url>\n"
        f"  <url><loc>{html.escape(https_url)}/llms.txt</loc><lastmod>{now_iso}</lastmod></url>\n"
        "</urlset>\n"
    )
    return "\n".join(llms_lines), robots_txt, sitemap_xml


def _render_footer_html(apt: AptConfig) -> str:
    """Render shared HTML footer for generated pages using config values."""
    year = datetime.datetime.now(datetime.timezone.utc).year
    portal_url = html.escape(apt.portal_url, quote=True) if apt.portal_url else ""
    homepage_clean = apt.homepage.rstrip("/") if apt.homepage else ""
    homepage_esc = html.escape(homepage_clean, quote=True)
    license_url = html.escape(f"{homepage_clean}/blob/main/LICENSE", quote=True) if homepage_clean else ""
    author = html.escape(apt.author)
    author_url = html.escape(apt.author_url, quote=True)
    author_html = f'<a href="{author_url}">{author}</a>' if apt.author_url else author
    license_html = f'<a href="{license_url}">MIT License</a>' if license_url else "MIT License"
    return (
        "<hr>\n"
        "<footer><p>"
        + (f'More projects: <a href="{portal_url}">dont-stop-me-now.com</a> · ' if portal_url else "")
        + (f'Project: <a href="{homepage_esc}">{homepage_esc}</a> · ' if homepage_clean else "")
        + f"&copy; {year} {author_html}. {license_html}.</p></footer>\n"
    )


def _render_index_html(
    apt: AptConfig,
    suite_packages: dict[str, list[IndexedPackage]],
    key_meta: dict[str, str],
    updated_iso: str,
) -> str:
    title = html.escape(apt.label)
    base_url = apt.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    http_url = f"http://{host_part}" if host_part else base_url
    https_url = f"https://{host_part}" if host_part else base_url

    homepage = html.escape(apt.homepage, quote=True)
    author = html.escape(apt.author)
    author_url = html.escape(apt.author_url, quote=True)
    author_html = f'<a href="{author_url}">{author}</a>' if apt.author_url else author
    now_utc_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    year = datetime.datetime.now(datetime.timezone.utc).year

    key_gpg_sha = key_meta.get("key_gpg_sha256", "")
    key_asc_sha = key_meta.get("key_asc_sha256", "")
    key_fp = key_meta.get("fingerprint", "")
    suites_list = list(suite_packages.keys())
    default_suite = suites_list[0] if suites_list else apt.suite
    total_pkgs = sum(len(v) for v in suite_packages.values())
    expat_backports_list = [line.strip() for line in (pathlib.Path(__file__).parent / "patches/expat/series").read_text(encoding="utf-8").splitlines() if "-CVE-" in line]
    openssl_backports_list = [line.strip() for line in (pathlib.Path(__file__).parent / "patches/openssl/series").read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]

    security_csv = pathlib.Path(__file__).with_name("security.csv")
    fixed_cves: set[str] = set()
    other_fixed_findings: set[str] = set()
    if security_csv.is_file():
        with security_csv.open(encoding="utf-8", newline="") as matrix:
            fixed_ids = {
                row["cve_id"] for row in csv.DictReader(matrix)
                if row["wheezy_status"] == "fixed" or row["precise_status"] == "fixed"
            }
            fixed_cves = {item for item in fixed_ids
                          if re.fullmatch(r"CVE-\d{4}-\d{4,}", item)}
            other_fixed_findings = fixed_ids - fixed_cves

    keyring_name = "dont-stop-me-now-archive-keyring.gpg"
    keyring_path = f"/etc/apt/trusted.gpg.d/{keyring_name}"

    def _apt_snippet(suite: str, action: str) -> str:
        sha_block = (
            f'  KEY_SHA256="{key_gpg_sha}"\n'
            f'  KEY_PATH="{keyring_path}"\n'
            '  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {\n'
            "    TEMP_KEYRING=$(mktemp) && \\\n"
            f'    wget -qO "$TEMP_KEYRING" {http_url}/key.gpg && \\\n'
            '    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \\\n'
            '    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"\n'
            '    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]\n'
            "  }\n"
            if key_gpg_sha
            else (
                f'  KEY_PATH="{keyring_path}"\n'
                '  [ -r "$KEY_PATH" ] || {\n'
                "    TEMP_KEYRING=$(mktemp) && \\\n"
                f'    wget -qO "$TEMP_KEYRING" {http_url}/key.gpg && \\\n'
                '    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"\n'
                '    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]\n'
                "  }\n"
            )
        )
        tail = (
            "apt-get install apache2 libapr1 libaprutil1"
            if action == "install"
            else (
                "apt-get upgrade\n"
                "# Or upgrade specific installed packages together (e.g. prefork + apr-util modules):\n"
                "# apt-get install apache2 apache2-mpm-prefork apache2.2-common apache2.2-bin apache2-utils libapr1 libaprutil1"
            )
        )
        return (
            "(\n"
            f"{sha_block}"
            ") && \\\n"
            f'echo "deb {http_url} {suite} {apt.component}" \\\n'
            f"  > /etc/apt/sources.list.d/{apt.origin}.list && \\\n"
            "apt-get update && \\\n"
            f"{tail}"
        )

    suite_labels = {
        "wheezy": "Debian 7 Wheezy (wheezy)",
        "precise": "Ubuntu 12.04 Precise (precise)",
    }
    install_details_html = "".join(
        f'<details{" open" if idx == 0 else ""}>'
        f"<summary>{html.escape(suite_labels.get(s, s))}</summary>"
        f"<pre>{html.escape(_apt_snippet(s, 'install'))}</pre>"
        "</details>\n"
        for idx, s in enumerate(suites_list)
    )
    upgrade_details_html = "".join(
        f'<details{" open" if idx == 0 else ""}>'
        f"<summary>{html.escape(suite_labels.get(s, s))}</summary>"
        f"<pre>{html.escape(_apt_snippet(s, 'upgrade'))}</pre>"
        "</details>\n"
        for idx, s in enumerate(suites_list)
    )

    key_meta_lines = []
    if key_fp:
        formatted_fp = " ".join(key_fp[i : i + 4] for i in range(0, len(key_fp), 4))
        key_meta_lines.append(f"<li><strong>OpenPGP Fingerprint:</strong> <code>{html.escape(formatted_fp)}</code></li>")
    if key_gpg_sha:
        key_meta_lines.append(f"<li><strong>SHA-256 (<code>key.gpg</code>):</strong> <code>{html.escape(key_gpg_sha)}</code></li>")
    if key_asc_sha:
        key_meta_lines.append(f"<li><strong>SHA-256 (<code>key.asc</code>):</strong> <code>{html.escape(key_asc_sha)}</code></li>")

    key_links_html = (
        '<p>Public keys: <a href="key.asc"><code>key.asc</code></a> (ASCII-armored) · '
        '<a href="key.gpg"><code>key.gpg</code></a> '
        '(binary keyring for <code>/etc/apt/keyrings/</code> or <code>/etc/apt/trusted.gpg.d/</code>)</p>\n'
        + (f"<ul>{''.join(key_meta_lines)}</ul>\n" if key_meta_lines else "")
        if (key_gpg_sha or key_asc_sha or key_fp)
        else ""
    )

    apache_test_docs_url = "https://github.com/amaxcz/apache22-legacy-backports/blob/main/docs/apache-test-harness.md"
    testing_html = (
        '<h2 id="testing-checks-title">Testing and verification</h2>'
        '<p>The patched Apache 2.2 source passes the complete pinned Apache-Test suite under every compiler and diagnostic profile used by the project. '
        'Each profile runs the same suite independently against its own Apache build; the suite is not reduced or replaced between profiles. '
        'The project-specific regression tests in <code>scripts/test_sanitizers.py</code> also run with each profile.</p>'
        '<p>Sanitizer matrix (7 profiles, <strong>6,871 Apache-Test checks</strong> per profile):</p>'
        '<ul>'
        '<li>GCC ASan/UBSan with LeakSanitizer, using <code>prefork</code></li>'
        '<li>GCC ASan/UBSan with LeakSanitizer, using <code>itk</code></li>'
        '<li>Clang ASan/UBSan with LeakSanitizer, using <code>prefork</code></li>'
        '<li>Clang ASan/UBSan with LeakSanitizer, using <code>worker</code></li>'
        '<li>Clang ASan/UBSan with LeakSanitizer, using <code>event</code></li>'
        '<li>Clang TSan, using <code>worker</code></li>'
        '<li>Clang TSan, using <code>event</code></li>'
        '</ul>'
        '<p>For ITK, LeakSanitizer is disabled only during focused process-identity checks because the MPM changes the server UID. It remains enabled during that profile\'s Apache-Test run, which runs as <code>www-data</code>.</p>'
        '<p>Additional diagnostic and profiling builds (each running the same complete Apache-Test suite):</p>'
        '<ul>'
        '<li>GCC ASan/UBSan at <code>-O0</code> and <code>-O2</code>, using <code>prefork</code></li>'
        '<li>GCC Valgrind Memcheck at <code>-O0</code>, using <code>prefork</code></li>'
        '<li>Valgrind Massif and Heaptrack memory profiling, each using <code>prefork</code></li>'
        '<li>Full-stack Clang ASan/UBSan with LeakSanitizer and use-after-scope checks, instrumenting Apache, APR with pool debugging, APR-util, Expat, PCRE, zlib, and OpenSSL, using <code>prefork</code></li>'
        '</ul>'
        '<p>Separately, the Wheezy and Precise workflows build and verify the actual packages in their target chroots with the legacy distribution toolchains. '
        'They check ABI and ELF properties, test configuration for all four packaged MPMs, exercise HTTP through each MPM, and run live shared-<code>mod_ssl</code> TLS, graceful-restart, and worker-recycling checks. '
        'Each target chroot also runs the complete pinned Apache-Test suite against its installed prefork package and checks both effective UID/GID assignments under packaged ITK. '
        f'<a href="{html.escape(apache_test_docs_url, quote=True)}">Apache-Test harness notes</a></p>'
    )

    rows_html = []
    for suite, pkgs in suite_packages.items():
        for pkg in pkgs:
            fname = html.escape(pathlib.Path(pkg.pool_relpath).name)
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(suite)}</code></td>"
                f"<td><code>{html.escape(pkg.control['Package'])}</code></td>"
                f"<td><code>{html.escape(pkg.control['Version'])}</code></td>"
                f"<td><code>{html.escape(pkg.control.get('Architecture', 'all'))}</code></td>"
                f"<td>{html.escape(_format_size(pkg.size))}</td>"
                f'<td><a href="{html.escape(pkg.pool_relpath, quote=True)}"><code>{fname}</code></a></td>'
                f'<td class="sha256"><code>{html.escape(pkg.sha256)}</code></td>'
                "</tr>"
            )

    footer_html = _render_footer_html(apt)

    canonical_url = html.escape(f"{https_url}/" if https_url else "", quote=True)
    canonical_html = f'<link rel="canonical" href="{canonical_url}">\n' if canonical_url else ""
    og_url_html = f'<meta property="og:url" content="{canonical_url}">\n' if canonical_url else ""
    page_title = f"{title} — Hardened Apache 2.2.22 for Wheezy & Precise"
    meta_desc = html.escape(
        "Security-hardened Apache HTTP Server 2.2.22 and APR-util packages for Debian 7 Wheezy and Ubuntu 12.04 Precise, preserving ABI 20051115.",
        quote=True,
    )
    meta_keywords = html.escape(
        "apache2, apache22-legacy-backports, apr-util, Debian 7 Wheezy, Ubuntu 12.04 Precise, "
        "OpenSSL 1.1.1zh, PCRE 8.45, zlib 1.4, Expat 2.11.0, CVE backports, APT repository",
        quote=True,
    )

    verify_cmd = (
        "apt-cache policy apache2 libapr1 libaprutil1\n"
        "apache2ctl -V\n"
        "apache2ctl -t"
    )
    unattended_55 = (
        'Unattended-Upgrade::Origins-Pattern {\n'
        + "".join(f'    "origin={apt.origin},archive={s}";\n' for s in suites_list)
        + '};'
    )
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        '<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate">\n'
        '<meta http-equiv="Pragma" content="no-cache">\n'
        '<meta http-equiv="Expires" content="0">\n'
        '<meta name="robots" content="index, follow">\n'
        f'<meta name="author" content="{author}">\n'
        '<meta name="referrer" content="no-referrer">\n'
        '<meta name="theme-color" content="#0f172a" media="(prefers-color-scheme: dark)">\n'
        '<meta name="theme-color" content="#f8fafc" media="(prefers-color-scheme: light)">\n'
        '<link rel="icon" type="image/svg+xml" href="favicon.svg">\n'
        f"<title>{page_title}</title>\n"
        f'<meta name="description" content="{meta_desc}">\n'
        f'<meta name="keywords" content="{meta_keywords}">\n'
        f"{canonical_html}"
        '<meta property="og:type" content="website">\n'
        f'<meta property="og:site_name" content="{title}">\n'
        f'<meta property="og:title" content="{page_title}">\n'
        f'<meta property="og:description" content="{meta_desc}">\n'
        f"{og_url_html}"
        '<meta name="twitter:card" content="summary">\n'
        f'<meta name="twitter:title" content="{page_title}">\n'
        f'<meta name="twitter:description" content="{meta_desc}">\n'
        "<style>\n"
        ":root{--bg:#ffffff;--fg:#1e293b;--muted:#475569;--card:#f8fafc;--border:#e2e8f0;--code-bg:#f1f5f9;--link:#0369a1}\n"
        "@media (prefers-color-scheme:dark){:root{--bg:#0f172a;--fg:#e2e8f0;--muted:#94a3b8;--card:#1e293b;--border:#334155;--code-bg:#0b1120;--link:#38bdf8}}\n"
        "*{box-sizing:border-box}\n"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1120px;margin:2rem auto;padding:0 1rem;line-height:1.55;background:var(--bg);color:var(--fg)}\n"
        "a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}\n"
        "h1{margin-bottom:.25rem;font-size:1.9rem}h2{margin-top:2rem;border-bottom:1px solid var(--border);padding-bottom:.35rem}h3{margin-top:1.25rem}\n"
        ".subtitle{margin:0 0 1rem;color:var(--muted);font-size:1.05rem;font-weight:500}\n"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.85rem;margin:1.25rem 0 1.5rem}\n"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.85rem 1rem}\n"
        ".card h3{margin:0 0 .3rem;font-size:1rem}.card p{margin:0;color:var(--muted);font-size:.9rem}\n"
        "pre,code{background:var(--code-bg);padding:2px 5px;border-radius:4px;font-size:.88em;border:1px solid var(--border)}\n"
        "pre{padding:12px;overflow:auto}pre code{border:none;padding:0}\n"
        ".table-wrap{overflow-x:auto;margin-top:.85rem}\n"
        "table{border-collapse:collapse;width:100%}\n"
        "th,td{border:1px solid var(--border);padding:6px 8px;text-align:left;vertical-align:top}\n"
        "th{background:var(--card);white-space:nowrap}\n"
        ".sha256 code{word-break:break-all;font-size:.8em}\n"
        ".chain{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.75rem;margin:1rem 0}\n"
        ".chain-step{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:.75rem .9rem}\n"
        ".chain-step strong{display:block;margin-bottom:.25rem;font-size:.92rem}\n"
        ".chain-step span{color:var(--muted);font-size:.85rem}\n"
        "footer{font-size:.9rem;color:var(--muted);margin-top:1.75rem}\n"
        "details{margin:.6rem 0;border:1px solid var(--border);border-radius:8px;padding:.55rem .85rem;background:var(--card)}\n"
        "details summary{cursor:pointer;font-weight:600}\n"
        "details pre{margin:.6rem 0 0}\n"
        "hr{border:0;border-top:1px solid var(--border);margin:2rem 0 1rem}\n"
        "</style></head>\n"
        f"<body><h1>{title}</h1>\n"
        '<p class="subtitle">We\'ll build our own httpd. With blackjack and patches.</p>\n'
        f'<p><a href="{homepage}">Project source on GitHub</a> · <a href="security/">Security / CVE Matrix</a> · <a href="security.csv"><code>security.csv</code></a></p>\n'
        "<p><strong>Keep existing Apache 2.2.22 installations on Debian 7 Wheezy and Ubuntu 12.04 Precise running safely without breaking module ABI or system libraries.</strong></p>\n"
        "<p>Every patch preserves <code>MODULE_MAGIC_NUMBER_MAJOR = 20051115</code> and the <code>struct request_rec</code> layout so existing third-party modules (including prebuilt <code>libapache2-mod-php5</code>) continue to load without recompilation. "
        f"Updated <code>OpenSSL 1.1.1zh</code> (+{len(openssl_backports_list)} backports), <code>PCRE 8.45</code> (ReDoS-bounded), <code>zlib 1.4</code>, and <code>Expat 2.11.0</code> (+{len(expat_backports_list)} PRs &amp; <code>SYS_getrandom</code> fallback) are compiled statically with hidden symbol visibility into target binaries, leaving system <code>libssl1.0.0</code>, <code>libpcre3</code>, <code>zlib1g</code>, and <code>libexpat1</code> untouched.</p>\n"
        '<div class="cards">\n'
        '<div class="card"><h3><a href="#packages">ABI 20051115 preserved</a></h3><p>Drop-in upgrade over stock Wheezy and Precise <code>apache2</code>, <code>libapr1</code>, <code>libaprutil1</code>, and <code>libapache2-mod-rpaf</code> packages.</p></div>\n'
        '<div class="card"><h3><a href="#changes">Isolated static libs</a></h3><p>Static OpenSSL 1.1.1zh+, PCRE 8.45, zlib 1.4, and Expat 2.11.0+ with Full RELRO and SSP.</p></div>\n'
        '<div class="card"><h3><a href="security/">VEX &amp; CVE Matrix</a></h3><p>Per-CVE status across Wheezy, Precise, and embedded static libraries (<a href="security.csv"><code>security.csv</code></a>).</p></div>\n'
        '<div class="card"><h3><a href="#apt-config">Multi-suite APT</a></h3><p>Separate <code>wheezy</code> and <code>precise</code> suites signed with RSA-4096 GPG.</p></div>\n'
        "</div>\n"
        '<h2 id="changes">What changes from the distribution package?</h2>\n'
        '<div class="table-wrap"><table><thead><tr><th>Area</th><th>Distribution package</th><th>Apache 2.2 Legacy Backports</th></tr></thead><tbody>\n'
        f'<tr><td>CVE coverage</td><td>EOL upstream/distro fixes</td><td>{len(fixed_cves)} distinct fixed CVEs and {len(other_fixed_findings)} other fixed findings in at least one suite (<a href="security/">full matrix</a>)</td></tr>\n'
        "<tr><td>Module ABI</td><td>MMN <code>20051115</code></td><td>Identical MMN <code>20051115</code> and unchanged <code>struct request_rec</code></td></tr>\n"
        "<tr><td>Crypto / Regex / XML</td><td>System OpenSSL 1.0.1, PCRE 8.30, zlib, Expat</td><td>Static OpenSSL 1.1.1zh+, PCRE 8.45, zlib 1.4, Expat 2.11.0+ (<code>-fvisibility=hidden</code>)</td></tr>\n"
        "<tr><td>Hardening</td><td>Partial RELRO</td><td>Full RELRO (<code>-Wl,-z,now</code>), SSP, <code>_FORTIFY_SOURCE=2</code>, 0 C warnings, PCRE ReDoS bounds</td></tr>\n"
        "</tbody></table></div>\n"
        '<h2 id="supported">Supported Systems</h2>\n'
        '<div class="table-wrap"><table><thead><tr><th>Distribution</th><th>APT Suite</th><th>Base Version</th><th>Architecture</th></tr></thead><tbody>\n'
        "<tr><td>Debian 7 Wheezy</td><td><code>wheezy</code></td><td><code>2.2.22-13+deb7u14</code> / <code>apr-util 1.4.1-3+deb7u1</code></td><td><code>amd64</code>, <code>all</code></td></tr>\n"
        "<tr><td>Ubuntu 12.04 Precise</td><td><code>precise</code></td><td><code>2.2.22-1ubuntu1.15</code> / <code>apr-util 1.3.12+dfsg-3</code></td><td><code>amd64</code>, <code>all</code></td></tr>\n"
        "</tbody></table></div>\n"
        '<h2 id="apt-config">APT Configuration (Debian 7 Wheezy &amp; Ubuntu 12.04 Precise)</h2>\n'
        "<p>APT 0.8/0.9 on Wheezy and Precise does not support <code>signed-by=</code> or modern TLS 1.2+ endpoints out of the box. "
        "Download the archive keyring over plain HTTP, verify its pinned SHA-256 checksum, and rely on the RSA-4096 <code>Release</code> signature "
        "(if your host has <code>apt-transport-https</code> and updated CA roots, you may switch the <code>deb</code> URL to <code>https://</code>):</p>\n"
        '<p>Optional APT preferences for limiting which packages this repository supplies are described in the '
        '<a href="https://github.com/amaxcz/apache22-legacy-backports/blob/main/README.md#optional-restrict-repository-scope-with-apt-pinning">APT pinning instructions</a>.</p>\n'
        '<h3>Deployment notes</h3>\n'
        '<p>For public-facing TLS, place a maintained reverse proxy in front of Apache 2.2 and keep the legacy server on a private interface; see <a href="https://github.com/amaxcz/nginx-legacy-backports">nginx-legacy-backports</a>. '
        'Legacy APT clients that need HTTPS may use <a href="https://github.com/amaxcz/ca-certificates-legacy-backports">ca-certificates-legacy-backports</a>.</p>\n'
        '<p><code>mod_ldap</code> uses the distribution LDAP library and its legacy GnuTLS 2.12 dependency; the static OpenSSL, PCRE, zlib and Expat updates in this repository do not update that system LDAP stack.</p>\n'
        "<h3>Clean Install</h3>\n"
        f"{install_details_html}"
        "<h3>Upgrade Existing Installation</h3>\n"
        "<p>Stock <code>apache2</code> and <code>libaprutil1</code> packages pin exact <code>= version</code> dependencies across MPM and helper packages, so use <code>apt-get upgrade</code> (or list all installed <code>apache2*</code> / <code>libaprutil1*</code> packages together):</p>\n"
        f"{upgrade_details_html}"
        f"{key_links_html}"
        "<h2>Verify Your Installation</h2>\n"
        f"<pre>{html.escape(verify_cmd)}</pre>\n"
        "<h2>Automatic Updates (<code>unattended-upgrades</code>)</h2>\n"
        "<p>To allow unattended-upgrades to install updated Apache 2.2 Legacy Backports packages, add <code>/etc/apt/apt.conf.d/55unattended-upgrades-apache22-legacy</code>:</p>\n"
        f"<pre>{html.escape(unattended_55)}</pre>\n"
        f"{testing_html}"
        '<h2 id="packages">Published Packages</h2>\n'
        f"<p>Repository updated: <code>{now_utc_str}</code> ({total_pkgs} package(s) across {len(suites_list)} suite(s))</p>\n"
        '<div class="table-wrap"><table><thead><tr><th>Suite</th><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>File</th><th>SHA-256</th></tr></thead>\n'
        f"<tbody>{''.join(rows_html)}</tbody></table></div>\n"
        f"{footer_html}"
        "</body></html>\n"
    )


def _render_security_html(
    apt: AptConfig,
    security_csv_path: pathlib.Path,
    updated_iso: str,
) -> str:
    rows: list[dict[str, str]] = []
    if security_csv_path.exists():
        with security_csv_path.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))

    total = len(rows)
    fixed_cnt = sum(1 for r in rows if "fixed" in (r.get("wheezy_status"), r.get("precise_status")))
    na_cnt = sum(1 for r in rows if (r.get("wheezy_status") == "not_affected" and r.get("precise_status") == "not_affected"))
    components = sorted({r.get("component", "") for r in rows if r.get("component")})
    homepage = html.escape(apt.homepage.rstrip("/"))
    title = html.escape(apt.label)

    def _status_badge(st: str) -> str:
        s = st.strip().lower()
        if s == "fixed":
            return '<span class="badge badge-fixed">fixed</span>'
        if s == "not_affected":
            return '<span class="badge badge-na">not_affected</span>'
        return f'<span class="badge badge-other">{html.escape(st)}</span>'

    def _fix_cell(ref: str) -> str:
        links = []
        for item in ref.split(";"):
            r = item.strip()
            if r.startswith(("patches/", "packaging/")):
                links.append(f'<a href="{homepage}/blob/main/{html.escape(r)}"><code>{html.escape(r)}</code></a>')
            elif r:
                links.append(f"<code>{html.escape(r)}</code>")
        return "; ".join(links)

    body_rows = []
    for r in rows:
        cid = html.escape(r.get("cve_id", ""))
        comp = html.escape(r.get("component", ""))
        sev = html.escape(r.get("severity", ""))
        w_st = _status_badge(r.get("wheezy_status", ""))
        p_st = _status_badge(r.get("precise_status", ""))
        fix_html = _fix_cell(r.get("fix_ref", ""))
        notes = html.escape(r.get("reason_or_notes", ""))
        nvd = r.get("nvd_url", "").strip()
        cve_link = f'<a href="{html.escape(nvd)}"><code>{cid}</code></a>' if nvd else f"<code>{cid}</code>"
        body_rows.append(
            f'<tr data-comp="{comp}" data-status="{html.escape(r.get("wheezy_status", ""))}" data-precise-status="{html.escape(r.get("precise_status", ""))}">'
            f"<td>{cve_link}</td>"
            f"<td><code>{comp}</code></td>"
            f"<td>{sev}</td>"
            f"<td>{w_st}</td>"
            f"<td>{p_st}</td>"
            f"<td>{fix_html}</td>"
            f"<td>{notes}</td>"
            "</tr>"
        )

    filter_btns = ['<button class="fbtn active" data-filter="all">All</button>']
    for c in components:
        filter_btns.append(f'<button class="fbtn" data-filter="{html.escape(c)}">{html.escape(c)}</button>')

    base_url = apt.base_url.rstrip("/")
    host_part = base_url.split("://", 1)[1] if "://" in base_url else base_url
    https_url = f"https://{host_part}" if host_part else base_url
    sec_canonical = html.escape(f"{https_url}/security/" if https_url else "", quote=True)
    sec_canonical_html = f'<link rel="canonical" href="{sec_canonical}">\n' if sec_canonical else ""

    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '<link rel="icon" href="../favicon.svg" type="image/svg+xml">\n'
        f"{sec_canonical_html}"
        f"<title>Security / CVE Matrix — {title}</title>\n"
        "<style>"
        ":root{--bg:#fff;--fg:#1f2328;--muted:#59636e;--border:#d1d9e0;--card:#f6f8fa;--code:#f6f8fa;--link:#0969da;--ok-bg:#dafbe1;--ok-fg:#116329;--na-bg:#ddf4ff;--na-fg:#0550ae}"
        "@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--border:#30363d;--card:#161b22;--code:#161b22;--link:#58a6ff;--ok-bg:#12261e;--ok-fg:#3fb950;--na-bg:#13233a;--na-fg:#79c0ff}}"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1280px;margin:2rem auto;padding:0 1rem;line-height:1.55;background:var(--bg);color:var(--fg)}"
        "h1{margin-bottom:.25rem}h2{margin-top:2rem}"
        "a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline}"
        "code{background:var(--code);padding:1px 4px;border-radius:4px;border:1px solid var(--border);font-size:.9em}"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.9rem;margin:1.25rem 0}"
        ".card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:.85rem 1rem}"
        ".card strong{display:block;font-size:1.4rem}"
        ".controls{display:flex;flex-wrap:wrap;gap:.45rem;align-items:center;margin:1rem 0}"
        ".fbtn{background:var(--card);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:.32rem .65rem;cursor:pointer;font-size:.88rem}"
        ".fbtn.active{background:var(--link);color:#fff;border-color:var(--link)}"
        "#cve-search{margin-left:auto;padding:.35rem .65rem;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--fg);min-width:220px}"
        ".table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.92rem}"
        "th,td{border:1px solid var(--border);padding:6px 8px;text-align:left;vertical-align:top}"
        "th{background:var(--card);white-space:nowrap}"
        ".badge{display:inline-block;padding:1px 7px;border-radius:999px;font-size:.82em;font-weight:600;white-space:nowrap}"
        ".badge-fixed{background:var(--ok-bg);color:var(--ok-fg)}"
        ".badge-na{background:var(--na-bg);color:var(--na-fg)}"
        "hr{border:0;border-top:1px solid var(--border);margin:2rem 0 1rem}"
        "</style></head>\n"
        f"<body><h1>Security &amp; VEX Matrix — {title}</h1>\n"
        f'<p><a href="../">&larr; Back to APT Repository</a> · <a href="../security.csv">Download <code>security.csv</code></a> · <a href="{homepage}">GitHub</a></p>\n'
        '<div class="cards">\n'
        f'<div class="card"><span>Tracked Entries</span><strong>{total}</strong></div>\n'
        f'<div class="card"><span>Fixed / Backported</span><strong>{fixed_cnt}</strong></div>\n'
        f'<div class="card"><span>Not Affected (VEX)</span><strong>{na_cnt}</strong></div>\n'
        f'<div class="card"><span>Updated (UTC)</span><strong style="font-size:1rem">{html.escape(updated_iso)}</strong></div>\n'
        "</div>\n"
        '<div class="controls">'
        f"{''.join(filter_btns)}"
        '<input id="cve-search" type="search" placeholder="Filter CVE, component, or notes...">'
        "</div>\n"
        '<div class="table-wrap"><table id="sec-table"><thead>'
        "<tr><th>CVE / ID</th><th>Component</th><th>Severity</th><th>Wheezy</th><th>Precise</th><th>Fix / Reference</th><th>Notes / VEX Rationale</th></tr>"
        f"</thead><tbody>{''.join(body_rows)}</tbody></table></div>\n"
        "<script>"
        "(function(){"
        "var active='all',q='',rows=document.querySelectorAll('#sec-table tbody tr'),btns=document.querySelectorAll('.fbtn'),inp=document.getElementById('cve-search');"
        "function apply(){for(var i=0;i<rows.length;i++){var r=rows[i],c=r.getAttribute('data-comp'),t=r.textContent.toLowerCase();r.style.display=((active==='all'||c===active)&&(!q||t.indexOf(q)!==-1))?'':'none';}}"
        "for(var i=0;i<btns.length;i++){btns[i].addEventListener('click',function(){for(var j=0;j<btns.length;j++)btns[j].classList.remove('active');this.classList.add('active');active=this.getAttribute('data-filter');apply();});}"
        "inp.addEventListener('input',function(){q=this.value.trim().toLowerCase();apply();});"
        "})();"
        "</script>\n"
        f"{_render_footer_html(apt)}"
        "</body></html>\n"
    )


def _sign_release(
    release_path: pathlib.Path,
    gpg_key_id: str,
    passphrase_env: Optional[str],
    output_dir: pathlib.Path,
) -> dict[str, str]:
    gpg_bin = shutil.which("gpg")
    if not gpg_bin:
        raise RepackError("gpg binary not found for Release signing")

    passphrase = os.environ.get(passphrase_env or "", "") if passphrase_env else ""
    base_cmd = [gpg_bin, "--batch", "--yes", "--pinentry-mode", "loopback"]
    if passphrase:
        base_cmd.extend(["--passphrase-fd", "0"])

    secret_input = passphrase + "\n" if passphrase else None

    release_gpg = release_path.with_name("Release.gpg")
    inrelease = release_path.with_name("InRelease")

    subprocess.run(
        [*base_cmd, "--armor", "--detach-sign", "-u", gpg_key_id, "-o", str(release_gpg), str(release_path)],
        check=True,
        input=secret_input,
        text=True,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        [*base_cmd, "--clearsign", "-u", gpg_key_id, "-o", str(inrelease), str(release_path)],
        check=True,
        input=secret_input,
        text=True,
        stderr=subprocess.PIPE,
    )

    key_gpg = output_dir / "key.gpg"
    key_asc = output_dir / "key.asc"
    subprocess.run([gpg_bin, "--batch", "--yes", "--export", "-o", str(key_gpg), gpg_key_id], check=True)
    subprocess.run([gpg_bin, "--batch", "--yes", "--armor", "--export", "-o", str(key_asc), gpg_key_id], check=True)

    fp_proc = subprocess.run(
        [gpg_bin, "--batch", "--with-colons", "--fingerprint", gpg_key_id],
        capture_output=True,
        text=True,
        check=True,
    )
    fingerprint = ""
    for line in fp_proc.stdout.splitlines():
        if line.startswith("fpr:"):
            parts = line.split(":")
            if len(parts) > 9 and parts[9]:
                fingerprint = parts[9]
                break

    return {
        "fingerprint": fingerprint,
        "key_gpg_sha256": sha256_file(key_gpg),
        "key_asc_sha256": sha256_file(key_asc),
    }


def build_apt_repo(
    cfg: RepoConfig,
    input_dirs: list[pathlib.Path],
    output_dir: pathlib.Path,
    *,
    suite_dirs: Optional[dict[str, list[pathlib.Path]]] = None,
    base_url_override: Optional[str] = None,
    gpg_key_id: Optional[str] = None,
    gpg_passphrase_env: Optional[str] = None,
) -> None:
    """Build the multi-suite APT repository in a sibling staging directory and swap into ``output_dir``."""
    apt = cfg.apt
    if base_url_override:
        apt = dataclasses.replace(apt, base_url=base_url_override.rstrip("/"))

    if suite_dirs:
        resolved_suites = suite_dirs
    else:
        resolved_suites = {apt.suite: input_dirs}

    output_dir = output_dir.resolve()
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = pathlib.Path(
        tempfile.mkdtemp(prefix=f".{output_dir.name}.stage.", dir=output_dir.parent)
    )

    try:
        now_rfc2822 = email.utils.formatdate(usegmt=True)
        valid_until_rfc2822 = email.utils.formatdate(timeval=time.time() + 90 * 86400, usegmt=True)
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        suite_packages: dict[str, list[IndexedPackage]] = {}
        key_meta: dict[str, str] = {}

        for suite_name, dirs in resolved_suites.items():
            selected = collect_packages(dirs, apt.component, apt.keep_versions)
            if not selected:
                raise RepackError(f"No .deb packages found for suite {suite_name!r}")

            indexed: list[IndexedPackage] = []
            for src_deb, ctrl in selected:
                pkg_name = ctrl["Package"]
                rel = _pool_relpath(apt.component, pkg_name, src_deb.name)
                dst_deb = stage_dir / rel
                dst_deb.parent.mkdir(parents=True, exist_ok=True)
                if dst_deb.exists() and sha256_file(dst_deb) != sha256_file(src_deb):
                    raise RepackError(
                        f"Pool filename collision for {rel} across suites (different file contents)"
                    )
                shutil.copy2(src_deb, dst_deb)
                size, md5, sha1, sha256 = _hash_file_all(dst_deb)
                indexed.append(
                    IndexedPackage(
                        source_path=src_deb,
                        control=ctrl,
                        pool_relpath=rel,
                        size=size,
                        md5=md5,
                        sha1=sha1,
                        sha256=sha256,
                    )
                )
            suite_packages[suite_name] = indexed

            suite_dir = stage_dir / "dists" / suite_name
            release_entries: list[tuple[str, int, str, str, str]] = []

            for arch in apt.architectures:
                arch_dir = suite_dir / apt.component / f"binary-{arch}"
                arch_dir.mkdir(parents=True, exist_ok=True)

                matching = [
                    p
                    for p in indexed
                    if p.control.get("Architecture", "all") in (arch, "all")
                ]
                packages_text = "\n".join(_format_stanza(p) for p in matching)
                raw_bytes = packages_text.encode("utf-8")
                gz_bytes = gzip.compress(raw_bytes, mtime=0)
                xz_bytes = lzma.compress(raw_bytes)

                arch_rel = (
                    f"Origin: {apt.origin}\n"
                    f"Label: {apt.label}\n"
                    f"Archive: {suite_name}\n"
                    f"Component: {apt.component}\n"
                    f"Architecture: {arch}\n"
                ).encode("utf-8")

                files = {
                    "Packages": raw_bytes,
                    "Packages.gz": gz_bytes,
                    "Packages.xz": xz_bytes,
                    "Release": arch_rel,
                }
                for fname, data in files.items():
                    fp = arch_dir / fname
                    fp.write_bytes(data)
                    by_hash_dir = arch_dir / "by-hash" / "SHA256"
                    by_hash_dir.mkdir(parents=True, exist_ok=True)
                    by_hash_path = by_hash_dir / hashlib.sha256(data).hexdigest()
                    if not by_hash_path.exists():
                        by_hash_path.write_bytes(data)
                    rel_to_suite = f"{apt.component}/binary-{arch}/{fname}"
                    release_entries.append(
                        (
                            rel_to_suite,
                            len(data),
                            hashlib.md5(data).hexdigest(),
                            hashlib.sha1(data).hexdigest(),
                            hashlib.sha256(data).hexdigest(),
                        )
                    )

            release_lines = [
                f"Origin: {apt.origin}",
                f"Label: {apt.label}",
                f"Suite: {suite_name}",
                f"Codename: {suite_name}",
                f"Date: {now_rfc2822}",
                f"Valid-Until: {valid_until_rfc2822}",
                f"Architectures: {' '.join(apt.architectures)}",
                f"Components: {apt.component}",
                f"Description: {apt.description}",
                "Acquire-By-Hash: yes",
                "MD5Sum:",
            ]
            for rel_p, sz, md5_h, _, _ in release_entries:
                release_lines.append(f" {md5_h} {sz:16d} {rel_p}")
            release_lines.append("SHA1:")
            for rel_p, sz, _, sha1_h, _ in release_entries:
                release_lines.append(f" {sha1_h} {sz:16d} {rel_p}")
            release_lines.append("SHA256:")
            for rel_p, sz, _, _, sha256_h in release_entries:
                release_lines.append(f" {sha256_h} {sz:16d} {rel_p}")

            release_path = suite_dir / "Release"
            release_path.write_text("\n".join(release_lines) + "\n", encoding="utf-8")

            if gpg_key_id:
                key_meta = _sign_release(
                    release_path, gpg_key_id, gpg_passphrase_env, stage_dir
                )

        releases_payload = {
            "generated_at": now_iso,
            "generator": {
                "apt_repo": __version__,
                "deb_utils": deb_utils.__version__,
            },
            "openpgp_fingerprint": key_meta.get("fingerprint", ""),
            "key_gpg_sha256": key_meta.get("key_gpg_sha256", ""),
            "key_asc_sha256": key_meta.get("key_asc_sha256", ""),
            "suites": list(suite_packages.keys()),
            "component": apt.component,
            "packages": [
                {
                    "suite": sname,
                    "package": p.control["Package"],
                    "version": p.control["Version"],
                    "architecture": p.control.get("Architecture", "all"),
                    "filename": p.pool_relpath,
                    "size": p.size,
                    "sha256": p.sha256,
                }
                for sname, pkgs in suite_packages.items()
                for p in pkgs
            ],
        }
        (stage_dir / "releases.json").write_text(
            json.dumps(releases_payload, indent=2) + "\n", encoding="utf-8"
        )
        (stage_dir / "index.html").write_text(
            _render_index_html(apt, suite_packages, key_meta, now_iso), encoding="utf-8"
        )
        security_csv = pathlib.Path(__file__).resolve().parent / "security.csv"
        if security_csv.exists():
            shutil.copy2(security_csv, stage_dir / "security.csv")
        security_dir = stage_dir / "security"
        security_dir.mkdir(parents=True, exist_ok=True)
        (security_dir / "index.html").write_text(
            _render_security_html(apt, security_csv, now_iso), encoding="utf-8"
        )
        (stage_dir / "favicon.svg").write_text(_render_favicon_svg(), encoding="utf-8")
        llms_txt, robots_txt, sitemap_xml = _render_discovery_files(
            apt, suite_packages, key_meta, now_iso
        )
        (stage_dir / "llms.txt").write_text(llms_txt, encoding="utf-8")
        (stage_dir / "robots.txt").write_text(robots_txt, encoding="utf-8")
        (stage_dir / "sitemap.xml").write_text(sitemap_xml, encoding="utf-8")

        backup_dir = None
        backup_parent = None
        if output_dir.exists():
            backup_parent = pathlib.Path(
                tempfile.mkdtemp(
                    prefix=f".{output_dir.name}.backup.", dir=output_dir.parent
                )
            )
            backup_dir = backup_parent / "previous"
            os.replace(output_dir, backup_dir)
        try:
            os.replace(stage_dir, output_dir)
        except Exception as publish_error:
            if backup_dir is not None and backup_dir.exists():
                try:
                    os.replace(backup_dir, output_dir)
                    backup_dir = None
                    if backup_parent is not None:
                        shutil.rmtree(backup_parent, ignore_errors=True)
                except Exception as rollback_error:
                    raise RuntimeError(
                        f"APT publication failed: {publish_error}; rollback also "
                        f"failed: {rollback_error}; previous repository remains at "
                        f"{backup_dir}"
                    ) from publish_error
            raise
        if backup_parent is not None:
            shutil.rmtree(backup_parent, ignore_errors=True)
    except Exception:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=pathlib.Path, default=pathlib.Path("config.toml"))
    parser.add_argument("--input-dir", type=pathlib.Path, action="append", default=[])
    parser.add_argument(
        "--suite-dir",
        action="append",
        default=[],
        metavar="SUITE=PATH",
        help="Map a suite name to a directory of .deb packages (repeatable)",
    )
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--gpg-key-id", default=None)
    parser.add_argument("--gpg-passphrase-env", default=None)
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} (deb_utils {deb_utils.__version__})",
    )
    args = parser.parse_args(argv)

    if not args.input_dir and not args.suite_dir:
        parser.error("at least one --input-dir or --suite-dir is required")

    suite_dirs: dict[str, list[pathlib.Path]] = {}
    for spec in args.suite_dir:
        if "=" not in spec:
            parser.error(f"invalid --suite-dir {spec!r}; expected SUITE=PATH")
        sname, spath = spec.split("=", 1)
        suite_dirs.setdefault(sname.strip(), []).append(pathlib.Path(spath.strip()))

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )
    cfg = load_config(args.config)
    build_apt_repo(
        cfg,
        args.input_dir,
        args.output_dir,
        suite_dirs=suite_dirs or None,
        base_url_override=args.base_url,
        gpg_key_id=args.gpg_key_id,
        gpg_passphrase_env=args.gpg_passphrase_env,
    )
    LOG.info("APT repository generated in %s", args.output_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
