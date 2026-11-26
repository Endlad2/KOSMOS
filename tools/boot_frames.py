#!/usr/bin/env python3
"""Capture a series of screenshots while a machine boots.

The boot screen is on screen for about a second, so a single screenshot taken
when the guest is ready is far too late.  This takes a frame every fraction of a
second from the moment QEMU starts and leaves the whole series on disk, which is
how the boot screen gets verified rather than assumed.

Usage:
    ./tools/boot_frames.py --image build/kosmos-bios.img --out build/frames
"""

import argparse
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(os.path.dirname(ROOT), ".tools")

QEMU = os.path.join(TOOLS, "sysroot/usr/bin/qemu-system-x86_64")
BIOS = os.path.join(TOOLS, "sysroot/usr/share/qemu")
OVMF = os.path.join(TOOLS, "sysroot/usr/share/OVMF/OVMF_CODE_4M.fd")


def environment():
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = os.path.join(TOOLS, "sysroot/usr/lib/x86_64-linux-gnu")
    env["QEMU_MODULE_DIR"] = os.path.join(TOOLS, "sysroot/usr/lib/x86_64-linux-gnu/qemu")
    return env


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--data")
    parser.add_argument("--out", required=True)
    parser.add_argument("--frames", type=int, default=16)
    parser.add_argument("--interval", type=float, default=0.25)
    parser.add_argument("--uefi", action="store_true")
    arguments = parser.parse_args(argv)

    os.makedirs(arguments.out, exist_ok=True)
    for stale in os.listdir(arguments.out):
        if stale.startswith("frame") and stale.endswith(".ppm"):
            os.unlink(os.path.join(arguments.out, stale))

    serial = os.path.join(arguments.out, "serial.log")
    monitor = os.path.join(arguments.out, "monitor.sock")
    if os.path.exists(monitor):
        os.unlink(monitor)

    command = [
        QEMU,
        "-m", "256",
        "-display", "none",
        "-nic", "none",
        "-no-reboot",
        "-serial", f"file:{serial}",
        "-monitor", f"unix:{monitor},server,nowait",
    ]
    if arguments.uefi:
        # `-L` is needed even here: without it QEMU cannot find its option ROMs
        # and exits before the monitor socket is ever usable.
        command += [
            "-L", BIOS,
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF}",
            "-drive", f"format=raw,file={arguments.image}",
        ]
    else:
        command += [
            "-L", BIOS,
            "-vga", "std",
            "-machine", "pc",
            "-drive", f"format=raw,file={arguments.image}",
        ]
    if arguments.data:
        command += ["-drive", f"format=raw,file={arguments.data}"]

    process = subprocess.Popen(
        command, env=environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    # The monitor socket appears a moment after the process starts.
    connection = None
    for _ in range(60):
        if os.path.exists(monitor):
            try:
                connection = socket.socket(socket.AF_UNIX)
                connection.connect(monitor)
                break
            except OSError:
                pass
        time.sleep(0.1)
    if connection is None:
        print("the monitor never appeared", file=sys.stderr)
        process.kill()
        return 1

    # Frames are taken back to back: the boot screen is short, and a pause
    # between frames is a frame that never gets captured.
    for index in range(arguments.frames):
        target = os.path.join(arguments.out, f"frame{index:02d}.ppm")
        try:
            connection.sendall(f"screendump {target}\n".encode())
        except BrokenPipeError:
            # The guest died or QEMU exited; what was captured is still useful.
            print(f"the monitor closed after {index} frame(s)", file=sys.stderr)
            break
        time.sleep(arguments.interval)

    connection.sendall(b"quit\n")
    time.sleep(0.3)
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()

    captured = sorted(f for f in os.listdir(arguments.out) if f.startswith("frame"))
    print(f"{len(captured)} frame(s) in {arguments.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
