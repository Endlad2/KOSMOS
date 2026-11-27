#!/usr/bin/env python3
"""Generate the QR code the crash screen shows.

The crash screen has to work when nothing else does, so its QR code is compiled
into the kernel rather than read from the volume.  This tool produces that file
from a URL, once, and the result is committed - the same arrangement as the boot
mark, and for the same reason.

Usage:
    ./tools/make_qr.py                     # rewrite media/qr.bmp
    ./tools/make_qr.py --url https://...   # a different destination
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Where the QR code points.  The crash screen tells the user to scan it for more
# information, so this is the address that has to be right.
DEFAULT_URL = "https://github.com/Endlad2/KOSMOS"

# Pixels per QR module in the generated bitmap.
#
# Four is the smallest size that keeps the code scannable when the kernel draws
# it at its natural size on a 1280x800 screen, and it makes each module an exact
# block of pixels - a QR code drawn at a fractional scale is one a phone cannot
# read.
MODULE_PIXELS = 4

# Quiet zone around the code, in modules.  The specification asks for four, and
# a code without it is a code that will not scan against a busy background.
QUIET_ZONE = 4


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--output", default=os.path.join(ROOT, "media/qr.bmp"))
    arguments = parser.parse_args(argv)

    try:
        import qrcode
    except ImportError:
        print(
            "qrcode is not installed; install it with `pip install qrcode`",
            file=sys.stderr,
        )
        return 1

    code = qrcode.QRCode(
        version=None,
        # Medium correction: enough damage tolerance to survive being printed or
        # photographed off a screen, without inflating the module count.
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=1,
        border=QUIET_ZONE,
    )
    code.add_data(arguments.url)
    code.make(fit=True)
    matrix = code.get_matrix()

    modules = len(matrix)
    size = modules * MODULE_PIXELS
    print(f"{arguments.url}: {modules}x{modules} modules, {size}x{size} pixels")

    # A bitmap, black on white: a QR code must have light modules around it, and
    # the crash screen draws it as it is rather than recolouring it.
    rows = []
    for row in range(modules):
        line = bytearray()
        for column in range(modules):
            value = 0x00 if matrix[row][column] else 0xFF
            line += bytes((value, value, value)) * MODULE_PIXELS
        # Each module row becomes MODULE_PIXELS identical pixel rows.
        for _ in range(MODULE_PIXELS):
            rows.append(bytes(line))

    # Bitmap rows run bottom up.
    pixels = b"".join(reversed(rows))
    row_bytes = size * 3
    padding = (-row_bytes) % 4
    if padding:
        pixels = b"".join(
            pixels[index : index + row_bytes] + b"\x00" * padding
            for index in range(0, len(pixels), row_bytes)
        )

    header_size = 40
    offset = 14 + header_size
    file_size = offset + len(pixels)

    header = bytearray()
    header += b"BM"
    header += file_size.to_bytes(4, "little")
    header += (0).to_bytes(4, "little")
    header += offset.to_bytes(4, "little")
    header += header_size.to_bytes(4, "little")
    header += size.to_bytes(4, "little", signed=True)
    header += size.to_bytes(4, "little", signed=True)
    header += (1).to_bytes(2, "little")  # planes
    header += (24).to_bytes(2, "little")  # bits per pixel
    header += (0).to_bytes(4, "little")  # no compression
    header += len(pixels).to_bytes(4, "little")
    header += (2835).to_bytes(4, "little", signed=True)  # 72 dpi
    header += (2835).to_bytes(4, "little", signed=True)
    header += (0).to_bytes(4, "little")
    header += (0).to_bytes(4, "little")
    assert len(header) == offset, len(header)

    os.makedirs(os.path.dirname(arguments.output), exist_ok=True)
    with open(arguments.output, "wb") as handle:
        handle.write(bytes(header))
        handle.write(pixels)
    print(f"wrote {arguments.output} ({file_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
