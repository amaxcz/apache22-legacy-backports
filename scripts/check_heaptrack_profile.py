#!/usr/bin/env python3
"""Return success when a Heaptrack text report records allocation events."""

import re
import sys


def main(path: str) -> int:
    pattern = re.compile(r"^calls to allocation functions:\s*([0-9]+)(?:\s|$)")
    try:
        with open(path, encoding="utf-8", errors="replace") as report:
            for line in report:
                match = pattern.match(line.strip())
                if match and int(match.group(1)) > 0:
                    return 0
    except OSError as exc:
        print(f"Cannot read Heaptrack report {path}: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} REPORT.txt", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
