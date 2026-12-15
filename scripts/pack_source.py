#!/usr/bin/env python3
"""Pack the patched Apache source tree into single or grouped .txt files for code/security review."""

import argparse
import io
import os
import subprocess
import sys
import tarfile

CODE_EXTS = (".c", ".h", ".l", ".y")
NON_LINUX_PREFIXES = (
    "docs/",
    "build/",
    "test/",
    "srclib/",
    "os/beos/",
    "os/bs2000/",
    "os/netware/",
    "os/os2/",
    "os/tpf/",
    "os/win32/",
    "server/mpm/beos/",
    "server/mpm/mpmt_os2/",
    "server/mpm/netware/",
    "server/mpm/winnt/",
    "modules/arch/netware/",
    "modules/arch/win32/",
    "support/win32/",
)

GROUPS = {
    "01-include-core.txt": lambda p: p.startswith(("include/", "os/unix/", "server/")),
    "02-modules-http-rewrite-aaa.txt": lambda p: p.startswith(
        ("modules/http/", "modules/mappers/", "modules/metadata/", "modules/filters/", "modules/aaa/")
    ),
    "03-modules-proxy-ssl.txt": lambda p: p.startswith(("modules/proxy/", "modules/ssl/")),
    "04-modules-other-support.txt": lambda p: p.startswith(("modules/", "support/"))
    and not p.startswith(
        (
            "modules/http/",
            "modules/mappers/",
            "modules/metadata/",
            "modules/filters/",
            "modules/aaa/",
            "modules/proxy/",
            "modules/ssl/",
        )
    ),
}


def load_members(branch: str, include_tests: bool = False):
    raw_tar = subprocess.check_output(["git", "archive", "--format=tar", branch])
    skip = tuple(d for d in NON_LINUX_PREFIXES if not (include_tests and d == "test/"))
    items = []
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        for m in sorted((x for x in tf.getmembers() if x.isfile()), key=lambda x: x.name):
            name = m.name
            if any(name.startswith(d) for d in skip):
                continue
            if not name.endswith(CODE_EXTS):
                continue
            fobj = tf.extractfile(m)
            if fobj is None:
                continue
            data = fobj.read()
            if b"\x00" in data:
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                # Preserve historical Latin-1 source comments instead of
                # silently replacing bytes with U+FFFD in audit bundles.
                text = data.decode("latin-1")
            items.append((name, text))
    return items


def write_bundle(items, out_path: str) -> int:
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", errors="replace") as out:
        for name, text in items:
            out.write("=" * 80 + "\n")
            out.write(f"FILE: {name}\n")
            out.write("=" * 80 + "\n")
            out.write(text)
            if not text.endswith("\n"):
                out.write("\n")
            out.write("\n")
    return len(items)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--branch", default="patched-source", help="Git ref/branch to pack (default: patched-source)")
    parser.add_argument("--out", default="work/apache2-2.2.22-patched-source.txt", help="Single output .txt path")
    parser.add_argument("--split-dir", default="work/audit-bundles", help="Directory for grouped .txt bundles")
    parser.add_argument("--split", action="store_true", help="Write 4 grouped bundles into --split-dir instead of 1 file")
    parser.add_argument("--include-tests", action="store_true", help="Include test/ files")
    args = parser.parse_args()

    items = load_members(args.branch, include_tests=args.include_tests)

    if args.split:
        for fname, pred in GROUPS.items():
            subset = [(n, t) for n, t in items if pred(n)]
            out_path = os.path.join(args.split_dir, fname)
            cnt = write_bundle(subset, out_path)
            sz = os.path.getsize(out_path)
            est_tok = sz // 4
            print(f"{out_path}: {cnt} files, {sz / 1024:.1f} KiB (~{est_tok // 1000}K tokens)")
    else:
        cnt = write_bundle(items, args.out)
        sz = os.path.getsize(args.out)
        est_tok = sz // 4
        print(f"Packed {cnt} files from {args.branch} into {args.out} ({sz / (1024 * 1024):.2f} MiB, ~{est_tok // 1000}K tokens)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
