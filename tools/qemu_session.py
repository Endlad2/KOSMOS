#!/usr/bin/env python3
"""Drive a booted KOSMOS image through a scripted console session.

This is the machine that makes "it works" a claim rather than an opinion.  It
boots an image under QEMU, types a sequence of command lines on the emulated
keyboard, and reports what the guest printed.

# How it works

Two channels reach the guest, and they are independent on purpose:

* the **serial port**, which the kernel logs to and the shell writes its output
  to, gives us the text - exact bytes, no OCR, no guessing;
* the **QEMU monitor**, over a unix socket, sends key presses and takes
  screenshots.

Typing goes through the monitor rather than through a pipe because KOSMOS reads
the keyboard driver, not a serial console.  A key name is the QEMU name for the
key (`spc` for space, `shift-2` for `@`), so the mapping from a character to a
key lives here, once.

# Usage

    tools/qemu_session.py --image build/kosmos-bios.img \\
        --data build/kosmos-data.img \\
        --script "dir|type README.TXT|exit 0" \\
        --shot build/session.png

Prints the guest's console output to stdout, so a caller can assert on it.
"""

import argparse
import os
import socket
import subprocess
import sys
import time

# The vendored toolchain.  Everything KOSMOS needs lives under `.tools` because
# the machine it is developed on has no root.
# The source tree is `KOSMOS/KOSMOS`; the vendored toolchain sits beside it, at
# `KOSMOS/.tools`, because it is shared by everything in the project rather than
# belonging to one crate.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(os.path.dirname(ROOT), ".tools")
QEMU = os.path.join(TOOLS, "sysroot", "usr", "bin", "qemu-system-x86_64")
QEMU_DATA = os.path.join(TOOLS, "sysroot", "usr", "share", "qemu")
OVMF = os.path.join(TOOLS, "sysroot", "usr", "share", "OVMF", "OVMF_CODE_4M.fd")

# Characters that need a modifier, or that QEMU does not name after themselves.
# A character that is not listed here and is not a letter or digit is a bug in
# this table, not something to guess at.
KEYS = {
    " ": "spc",
    "\\": "backslash",
    ".": "dot",
    ",": "comma",
    "-": "minus",
    "=": "equal",
    "/": "slash",
    ";": "semicolon",
    "'": "apostrophe",
    "[": "bracket_left",
    "]": "bracket_right",
    "`": "grave_accent",
    "!": "shift-1",
    "@": "shift-2",
    "#": "shift-3",
    "$": "shift-4",
    "%": "shift-5",
    "^": "shift-6",
    "&": "shift-7",
    "*": "shift-8",
    "(": "shift-9",
    ")": "shift-0",
    "_": "shift-minus",
    "+": "shift-equal",
    "{": "shift-bracket_left",
    "}": "shift-bracket_right",
    "|": "shift-backslash",
    ":": "shift-semicolon",
    '"': "shift-apostrophe",
    "<": "shift-comma",
    ">": "shift-dot",
    "?": "shift-slash",
    "~": "shift-grave_accent",
}


def key_for(character):
    """The QEMU key name for one character."""
    if character in KEYS:
        return KEYS[character]
    if character.isupper():
        return "shift-" + character.lower()
    if character.isalnum():
        return character
    raise SystemExit(f"qemu_session: no key mapping for {character!r}")


class Session:
    """A running guest and the monitor connection that controls it."""

    def __init__(self, image, data, uefi, monitor_path, serial_path, debug_log):
        self.monitor_path = monitor_path
        self.serial_path = serial_path
        if os.path.exists(monitor_path):
            os.unlink(monitor_path)

        env = os.environ.copy()
        env["LD_LIBRARY_PATH"] = os.path.join(TOOLS, "sysroot", "usr", "lib", "x86_64-linux-gnu")
        env["QEMU_MODULE_DIR"] = os.path.join(
            TOOLS, "sysroot", "usr", "lib", "x86_64-linux-gnu", "qemu"
        )

        command = [
            QEMU,
            "-L", QEMU_DATA,
            "-m", "256",
            "-smp", "1",
            # `pc` has the IDE controller the ATA driver speaks to; `q35` only
            # has AHCI, which KOSMOS does not drive yet.
            "-machine", "pc",
            "-display", "none",
            "-nic", "none",
            "-no-reboot",
            "-serial", f"file:{serial_path}",
            "-drive", f"format=raw,file={image}",
            "-monitor", f"unix:{monitor_path},server,nowait",
        ]
        if data:
            command += ["-drive", f"format=raw,file={data}"]
        if uefi:
            command += ["-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}"]
        else:
            command += ["-vga", "std"]
        if debug_log:
            command += ["-d", "int", "-D", debug_log]

        self.process = subprocess.Popen(
            command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        # Wait for the monitor socket to appear, rather than sleeping a fixed
        # time and hoping.
        deadline = time.time() + 15
        while not os.path.exists(monitor_path):
            if time.time() > deadline:
                self.close()
                raise SystemExit("qemu_session: the monitor socket never appeared")
            time.sleep(0.1)

        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(monitor_path)
        time.sleep(0.3)

        # The firmware needs time to hand over and the kernel to boot; the
        # prompt appearing in the serial log is the signal, not a timer.
        self.wait_for(">", timeout=45)

    def send(self, command):
        self.socket.sendall((command + "\n").encode())

    def type_text(self, text, delay=0.06):
        for character in text:
            self.send(f"sendkey {key_for(character)}")
            time.sleep(delay)

    def type_line(self, line, settle=0.7):
        if line:
            self.type_text(line)
        self.send("sendkey ret")
        time.sleep(settle)

    def output(self):
        try:
            with open(self.serial_path, "r", errors="replace") as handle:
                return handle.read()
        except FileNotFoundError:
            return ""

    def wait_for(self, marker, timeout=30):
        """Block until the guest's output contains `marker`."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if marker in self.output():
                return True
            time.sleep(0.2)
        return False

    def screenshot(self, path):
        """Write a screenshot, given as a path the monitor can parse.

        The QEMU monitor splits its command line on whitespace and has no
        quoting, so a path containing a space silently produces a screenshot
        somewhere unexpected.  This project lives under a directory whose name
        has a space in it, so the dump is always written to a fixed relative
        name and moved into place afterwards.
        """
        staging = "build/shot.ppm"
        self.send(f"screendump {staging}")
        time.sleep(1.5)
        if not os.path.exists(staging):
            return False
        os.replace(staging, path)
        return os.path.exists(path)

    def close(self):
        try:
            self.send("quit")
            time.sleep(0.3)
        except (BrokenPipeError, OSError):
            pass
        try:
            self.socket.close()
        except (AttributeError, OSError):
            pass
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True, help="disk image to boot")
    parser.add_argument("--data", help="second disk, the data volume")
    parser.add_argument("--uefi", action="store_true", help="boot over UEFI rather than BIOS")
    parser.add_argument("--script", default="", help="command lines, separated by |")
    parser.add_argument("--shot", help="write a screenshot here")
    parser.add_argument("--serial", default="build/serial.log", help="where the guest's output goes")
    parser.add_argument("--debug-log", help="QEMU interrupt log, for diagnosing a crash")
    parser.add_argument("--quiet", action="store_true", help="do not echo the guest's output")
    arguments = parser.parse_args(argv)

    os.makedirs(os.path.dirname(os.path.abspath(arguments.serial)), exist_ok=True)
    if os.path.exists(arguments.serial):
        os.unlink(arguments.serial)

    session = Session(
        arguments.image,
        arguments.data,
        arguments.uefi,
        "build/monitor.sock",
        arguments.serial,
        arguments.debug_log,
    )
    try:
        for line in arguments.script.split("|"):
            session.type_line(line)
        # Let the last command finish before reading the output.
        time.sleep(1.5)
        if arguments.shot:
            session.screenshot(arguments.shot)
    finally:
        session.close()

    output = session.output()
    if not arguments.quiet:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
