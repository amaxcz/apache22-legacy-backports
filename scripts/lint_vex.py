#!/usr/bin/env python3
"""CI linter verifying security.csv, patch series manifests, and README/apt_repo consistency."""

import csv
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    errors = []

    # 1. Validate security.csv rows against patch files and series
    csv_path = ROOT / "security.csv"
    apache_series = [
        line.strip()
        for line in (ROOT / "patches/apache2/series").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    apr_series = [
        line.strip()
        for line in (ROOT / "patches/apr/series").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    apr_util_series = [
        line.strip()
        for line in (ROOT / "patches/apr-util/series").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    with csv_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    if not rows:
        errors.append("security.csv is empty")

    for i, row in enumerate(rows, start=2):
        fix_ref = (row.get("fix_ref") or "").strip()
        comp = (row.get("component") or "").strip()
        cve = (row.get("cve_id") or "").strip()
        if fix_ref.startswith("patches/") or fix_ref.startswith("packaging/"):
            p = ROOT / fix_ref
            if not p.is_file():
                errors.append(f"security.csv:{i} ({cve}): missing patch file {fix_ref}")
            if comp == "apache2" and fix_ref.startswith("patches/apache2/"):
                name = p.name
                if name not in apache_series:
                    errors.append(f"security.csv:{i} ({cve}): {name} not in patches/apache2/series")
            if comp == "apr" and fix_ref.startswith("patches/apr/"):
                name = p.name
                if name not in apr_series:
                    errors.append(f"security.csv:{i} ({cve}): {name} not in patches/apr/series")
            if comp == "apr-util" and fix_ref.startswith("patches/apr-util/"):
                name = p.name
                if name not in apr_util_series:
                    errors.append(f"security.csv:{i} ({cve}): {name} not in patches/apr-util/series")

    # 2. Ensure every patch file in patches/apache2/series exists
    for name in apache_series:
        if not (ROOT / "patches/apache2" / name).is_file():
            errors.append(f"patches/apache2/series references missing file: {name}")

    # 3. Check README.md & apt_repo.py for stale URLs / versions
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "/security.html" in readme:
        errors.append("README.md still references stale /security.html instead of /security/")
    if f"**{len(apache_series)} patches**" not in readme:
        errors.append(f"README.md patch count does not match patches/apache2/series ({len(apache_series)})")

    apt_repo = (ROOT / "apt_repo.py").read_text(encoding="utf-8")
    if "OpenSSL 1.1.1w" in apt_repo or "zlib 1.3.2" in apt_repo:
        errors.append("apt_repo.py still references stale OpenSSL 1.1.1w or zlib 1.3.2")

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    print(f"VEX lint passed: {len(rows)} CSV rows, {len(apache_series)} apache2 patches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
