#!/usr/bin/env python3
"""Generate the NT status codes from the reference header.

Two thousand eight hundred of them, and every one has to match the number
Windows uses: a program compares against the value, not the name, so a typo is a
behaviour difference rather than a compile error.  That is a job for a script and
a fixed input, not for transcription by hand.

The output is committed.  This tool exists so the file can be regenerated and
diffed when the reference moves, not so the build depends on it.

Usage:
    ./tools/gen_ntstatus.py --header ../reactos/sdk/include/psdk/ntstatus.h
"""

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# `#define STATUS_FOO ((NTSTATUS)0xC0000001)` and the simpler `0xC0000001` form.
DEFINE = re.compile(
    r"^#define\s+(STATUS_[A-Za-z0-9_]+)\s+"
    r"(?:\(\s*\(NTSTATUS\)\s*)?(0x[0-9A-Fa-f]+|[0-9]+)[Ll]?\s*\)?\s*$"
)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--header", required=True)
    parser.add_argument(
        "--output",
        default=os.path.join(ROOT, "lib/kosmos-nt/src/status_codes.rs"),
    )
    arguments = parser.parse_args(argv)

    codes = []
    seen = set()
    with open(arguments.header, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = DEFINE.match(line.strip())
            if not match:
                continue
            name, value = match.group(1), int(match.group(2), 0)
            if name in seen:
                continue
            seen.add(name)
            codes.append((name, value))

    if not codes:
        print("no status codes found; is the header the right one?", file=sys.stderr)
        return 1

    lines = [
        "//! The NT status codes.",
        "//!",
        "//! Generated from the reference header by `tools/gen_ntstatus.py`; do not",
        "//! edit.  The numbers matter more than the names - a program compares",
        "//! against the value - so they are taken from a machine rather than typed.",
        "",
        f"/// How many codes there are.",
        f"pub const COUNT: usize = {len(codes)};",
        "",
        "/// The codes, as `(name, value)`.",
        "pub static CODES: &[(&str, u32)] = &[",
    ]
    for name, value in codes:
        lines.append(f'    ("{name}", 0x{value:08X}),')
    lines.append("];")
    lines.append("")

    os.makedirs(os.path.dirname(arguments.output), exist_ok=True)
    with open(arguments.output, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))

    print(f"{len(codes)} status codes -> {arguments.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
