#!/usr/bin/env python
"""Prepend a prepared changelog stanza without interpolating shell input as code."""

import re
import sys


def main():
    if len(sys.argv) != 4:
        sys.stderr.write("usage: prepend_debian_changelog.py FILE STAMP DATE\n")
        return 2
    path, stamp, date = sys.argv[1:]
    if not re.match(r"^[0-9]{8}\.[0-9]{4}$", stamp):
        sys.stderr.write("invalid UTC package stamp: %s\n" % stamp)
        return 2
    stanza = sys.stdin.read()
    if "@STAMP@" not in stanza or "@DATE@" not in stanza:
        sys.stderr.write("changelog template lacks required placeholders\n")
        return 2
    stanza = stanza.replace("@STAMP@", stamp).replace("@DATE@", date)
    with open(path, "r") as source:
        previous = source.read()
    with open(path, "w") as target:
        target.write(stanza)
        target.write(previous)
    return 0


if __name__ == "__main__":
    sys.exit(main())
