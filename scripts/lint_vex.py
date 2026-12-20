#!/usr/bin/env python3
"""CI linter verifying security.csv, patch series manifests, and README/apt_repo consistency."""

import csv
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    errors = []

    # 1. Validate security.csv rows against patch files and series
    csv_path = ROOT / "security.csv"
    series = {}
    for manifest in sorted((ROOT / "patches").glob("*/series")):
        entries = [
            line.strip() for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        for name in entries:
            if not (manifest.parent / name).is_file():
                errors.append(f"{manifest.relative_to(ROOT)} references missing file: {name}")
        for patch in sorted(manifest.parent.glob("*.patch")):
            if patch.name not in entries:
                errors.append(f"{patch.relative_to(ROOT)} is absent from {manifest.relative_to(ROOT)}")
        if len(entries) != len(set(entries)):
            errors.append(f"{manifest.relative_to(ROOT)} contains duplicate patches")
        series[manifest.parent.name] = entries

    apache_series = series["apache2"]

    with csv_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    if not rows:
        errors.append("security.csv is empty")

    # An advisory may cover multiple components.
    seen = set()
    statuses = {"affected", "fixed", "not_affected", "under_investigation"}
    for i, row in enumerate(rows, start=2):
        fix_ref = (row.get("fix_ref") or "").strip()
        cve = (row.get("cve_id") or "").strip()
        component = (row.get("component") or "").strip()
        key = (cve, component)
        if not cve or not component:
            errors.append(f"security.csv:{i}: advisory ID and component are required")
        elif key in seen:
            errors.append(f"security.csv:{i} ({cve}): duplicate entry for {component}")
        seen.add(key)
        for suite in ("wheezy", "precise"):
            status = row.get(f"{suite}_status")
            if status not in statuses:
                errors.append(f"security.csv:{i} ({cve}): invalid {suite} status {status!r}")
            if status == "not_affected" and not (row.get("reason_or_notes") or "").strip():
                errors.append(f"security.csv:{i} ({cve}): missing {suite} justification")
        for ref in (part.strip() for part in fix_ref.split(";")):
            if ref.startswith("patches/") or ref.startswith("packaging/"):
                p = ROOT / ref
                if ref.startswith("patches/"):
                    patch_component = ref.split("/", 2)[1]
                    component_map = {
                        "apache2": "apache2", "apr": "apr", "apr-util": "apr-util",
                        "expat": "expat", "openssl": "openssl", "mod_rpaf": "libapache2-mod-rpaf",
                    }
                    expected_component = component_map.get(patch_component)
                    if expected_component and component != expected_component:
                        errors.append(
                            f"security.csv:{i} ({cve}): fix path component {patch_component} "
                            f"does not match component {component}"
                        )
                elif ref.startswith("packaging/"):
                    path_component = pathlib.PurePosixPath(ref).name.split("-CVE-", 1)[0]
                    if path_component.startswith("apr-util") and component != "apr-util":
                        errors.append(f"security.csv:{i} ({cve}): packaging fix path does not match component {component}")
                    elif path_component == "apr" and component != "apr":
                        errors.append(f"security.csv:{i} ({cve}): packaging fix path does not match component {component}")
                if not p.is_file():
                    errors.append(f"security.csv:{i} ({cve}): missing patch file {ref}")
                if ref.startswith("patches/") and p.parent.name in series and p.name not in series[p.parent.name]:
                    errors.append(
                        f"security.csv:{i} ({cve}): {p.name} not in patches/{p.parent.name}/series"
                    )

    for suite in ("wheezy", "precise"):
        script = f"scripts/build_{suite}.sh"
        build = (ROOT / script).read_text(encoding="utf-8")
        active_build_lines = [
            line for line in build.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        for patch in sorted((ROOT / "packaging" / suite).glob("*.patch")):
            relative = patch.relative_to(ROOT).as_posix()
            references = [line for line in active_build_lines if relative in line]
            applied = any(
                re.search(r"\bpatch\b", line) and "<" in line
                for line in references
            )
            if suite == "precise":
                applied = applied or any(
                    re.search(r"\badd_(?:apr_)?dpatch\b", line)
                    for line in references
                )
            if not applied:
                errors.append(f"{relative} is absent from {script}")
        if suite == "precise":
            if 'done < "$REPO_DIR/patches/apr/series"' not in build:
                errors.append(f"{script} does not apply the shared APR series to Precise")
            if 'add_apr_dpatch "$patch_id" "$patch_file"' not in build:
                errors.append(f"{script} does not apply each APR series entry as a dpatch")
            precise_aprutil = (ROOT / script).read_text(encoding="utf-8")
            aprutil_entries = set(series["apr-util"])
            aprutil_mapping = {
                "CVE-2026-32327.patch": ("apply", "patches/apr-util/CVE-2026-32327.patch"),
                "CVE-2026-34502.patch": ("apply", "patches/apr-util/CVE-2026-34502.patch"),
                "CVE-2022-25147.patch": ("apply", "patches/apr-util/CVE-2022-25147.patch"),
                "CVE-2025-49506.patch": ("replace", "packaging/precise/apr-util-CVE-2025-49506.patch"),
                "openssl-1.1.1-support.patch": ("exclude", "1.1.1-only driver compatibility patch is intentionally not applied"),
                "brigade-flatten-zero-length.patch": ("apply", "patches/apr-util/brigade-flatten-zero-length.patch"),
                "bucket-allocation-oom-safety.patch": ("apply", "patches/apr-util/bucket-allocation-oom-safety.patch"),
                "brigade-length-and-flatten-errors.patch": ("apply", "patches/apr-util/brigade-length-and-flatten-errors.patch"),
            }
            if aprutil_entries != set(aprutil_mapping):
                errors.append("Precise APR-util mapping does not account for every shared APR-util series entry")
            for name, (action, reference) in aprutil_mapping.items():
                if action == "apply":
                    applies_patch = any(
                        re.search(r"\badd_dpatch\b", line) and reference in line
                        for line in active_build_lines
                    )
                    if not applies_patch:
                        errors.append(f"Precise APR-util does not apply shared patch {name}")
                elif action == "replace":
                    replacement = any(
                        re.search(r"\badd_dpatch\b", line) and reference in line
                        for line in active_build_lines
                    )
                    if not replacement:
                        errors.append(f"Precise APR-util replacement for {name} is missing: {reference}")
                elif action == "exclude" and reference not in precise_aprutil:
                    errors.append(f"Precise APR-util exclusion for {name} lacks its documented reason")
        for shared_patch in (
            "packaging/apache2-htcacheclean-init.patch",
            "packaging/apache2-htcacheclean-cron.patch",
        ):
            references = [line for line in active_build_lines if shared_patch in line]
            if not any(re.search(r"\bpatch\b", line) and "<" in line for line in references):
                errors.append(f"{shared_patch} is not applied by an active patch command in {script}")
            elif not any("--fuzz=0" in line for line in references):
                errors.append(f"{shared_patch} is not applied with --fuzz=0 in {script}")

    matrix_path = ROOT / "security" / "cve-matrix.md"
    matrix = matrix_path.read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^)]+)\)", matrix):
        if not link.startswith("../patches/"):
            continue
        patch = (matrix_path.parent / link).resolve()
        if patch.is_dir():
            continue
        if not patch.is_file():
            errors.append(f"security/cve-matrix.md references missing patch {link}")
        elif patch.parent.name in series and patch.name not in series[patch.parent.name]:
            errors.append(f"security/cve-matrix.md references patch outside series {link}")

    # 3. Check README.md & apt_repo.py for stale URLs / versions
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "/security.html" in readme:
        errors.append("README.md still references stale /security.html instead of /security/")
    if f"**{len(apache_series)} patches**" not in readme:
        errors.append(f"README.md patch count does not match patches/apache2/series ({len(apache_series)})")
    expat_backports = sum("-CVE-" in patch for patch in series["expat"])
    openssl_backports = len(series["openssl"])
    if f"**{expat_backports} Expat PR backports**" not in readme:
        errors.append("README.md Expat backport count does not match patches/expat/series")
    if f"**{openssl_backports} OpenSSL backports**" not in readme:
        errors.append("README.md OpenSSL backport count does not match patches/openssl/series")

    apt_repo = (ROOT / "apt_repo.py").read_text(encoding="utf-8")
    if "apt-get install apache2 libapr1 libaprutil1" not in apt_repo:
        errors.append("apt_repo.py must include libapr1 in the install command")
    if "OpenSSL 1.1.1w" in apt_repo or "zlib 1.3.2" in apt_repo:
        errors.append("apt_repo.py still references stale OpenSSL 1.1.1w or zlib 1.3.2")
    if "len(openssl_backports_list)" not in apt_repo:
        errors.append("apt_repo.py OpenSSL backport count is not derived from patches/openssl/series")
    if "len(expat_backports_list)" not in apt_repo:
        errors.append("apt_repo.py Expat PR count is not derived from patches/expat/series")

    sanitizer_workflow = (ROOT / ".github" / "workflows" / "sanitizer-check.yml").read_text(encoding="utf-8")
    matrix_match = re.search(
        r"^  sanitizers:\n(?P<job>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
        sanitizer_workflow,
        re.MULTILINE | re.DOTALL,
    )
    matrix_profiles = re.findall(
        r"^\s+- id: ([A-Za-z0-9_-]+)$", matrix_match.group("job"), re.MULTILINE
    ) if matrix_match else []
    expected_profiles = {
        "gcc-asan-ubsan", "gcc-asan-ubsan-itk", "clang-asan-ubsan",
        "clang-asan-ubsan-worker", "clang-asan-ubsan-event",
        "clang-tsan-worker", "clang-tsan-event",
    }
    if set(matrix_profiles) != expected_profiles or len(matrix_profiles) != 7:
        errors.append("sanitizer-check.yml base sanitizer matrix does not match the documented seven profiles")
    if "Sanitizer matrix (7 profiles" not in apt_repo or "Sanitizer matrix (7 profiles" not in readme:
        errors.append("README.md and apt_repo.py must document the seven sanitizer profiles")
    for profile in expected_profiles:
        if profile not in sanitizer_workflow:
            errors.append(f"sanitizer-check.yml is missing documented sanitizer profile {profile}")

    releases = (ROOT / ".github" / "workflows" / "publish-releases.yml").read_text(encoding="utf-8")
    if "expat_backports=$(grep -c -- '-CVE-' patches/expat/series)" not in releases or "(+${expat_backports} PRs)" not in releases:
        errors.append("publish-releases.yml Expat PR count is not derived from patches/expat/series")
    if "openssl_backports=$(awk" not in releases or "(+${openssl_backports} backports)" not in releases:
        errors.append("publish-releases.yml OpenSSL backport count is not derived from patches/openssl/series")

    try:
        upstream_sha = (ROOT / "upstream-tarballs.sha").read_text(encoding="ascii").strip()
    except OSError:
        upstream_sha = ""
    if not re.fullmatch(r"[0-9a-f]{40}", upstream_sha):
        errors.append("upstream-tarballs.sha must contain one full Git SHA")
    for workflow in ("build-wheezy.yml", "build-precise.yml", "sanitizer-check.yml"):
        workflow_text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        if "ref: ${{ steps.upstream.outputs.sha }}" not in workflow_text or "cat repo/upstream-tarballs.sha" not in workflow_text:
            errors.append(f"{workflow} does not use upstream-tarballs.sha")

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    print(f"VEX lint passed: {len(rows)} CSV rows, {len(apache_series)} apache2 patches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
