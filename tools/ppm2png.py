#!/usr/bin/env python3
"""Convert a QEMU screendump to PNG.

QEMU writes a PPM, which no browser will show and no reviewer wants to open.
The conversion is a pure format change - no scaling, no cropping - so the
picture is exactly what the guest drew.

Standard library only: this has to run on a machine where installing a Python
package is not an option.
"""

import argparse
import struct
import sys
import zlib


def read_ppm(path):
    """Parse a binary PPM into (width, height, rgb bytes)."""
    with open(path, "rb") as handle:
        data = handle.read()

    # The header is three whitespace separated tokens after the magic, then one
    # whitespace character, then the pixels.  Comments start with `#`.
    if not data.startswith(b"P6"):
        raise SystemExit(f"{path}: not a binary PPM (expected P6)")

    position = 2
    fields = []
    while len(fields) < 3:
        while position < len(data) and data[position : position + 1].isspace():
            position += 1
        if data[position : position + 1] == b"#":
            while position < len(data) and data[position] != 0x0A:
                position += 1
            continue
        start = position
        while position < len(data) and not data[position : position + 1].isspace():
            position += 1
        fields.append(int(data[start:position]))
    position += 1  # the single whitespace character after the maximum

    width, height, maximum = fields
    if maximum != 255:
        raise SystemExit(f"{path}: only 8 bit channels are supported (max was {maximum})")

    pixels = data[position : position + width * height * 3]
    if len(pixels) != width * height * 3:
        raise SystemExit(f"{path}: truncated pixel data")
    return width, height, pixels


def write_png(path, width, height, pixels):
    """Write an 8 bit RGB PNG."""
    # Each row is prefixed with a filter type byte; 0 means "no filter", which
    # is what a screen capture wants - the data is already dense and the
    # compressor handles the rest.
    raw = bytearray()
    stride = width * 3
    for row in range(height):
        raw.append(0)
        raw.extend(pixels[row * stride : (row + 1) * stride])

    def chunk(kind, payload):
        return (
            struct.pack(">I", len(payload))
            + kind
            + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    with open(path, "wb") as handle:
        handle.write(b"\x89PNG\r\n\x1a\n")
        handle.write(chunk(b"IHDR", header))
        handle.write(chunk(b"IDAT", zlib.compress(bytes(raw), 6)))
        handle.write(chunk(b"IEND", b""))


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", help="PPM written by `screendump`")
    parser.add_argument("destination", help="PNG to write")
    arguments = parser.parse_args(argv)

    width, height, pixels = read_ppm(arguments.source)
    write_png(arguments.destination, width, height, pixels)
    print(f"wrote {arguments.destination} {width} x {height}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
