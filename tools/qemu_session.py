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
import shutil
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


def first_existing(*candidates):
    """The first path that exists, or the last one, so a missing tool is named.

    The vendored copies under `.tools` are a development convenience: the build
    image has QEMU and OVMF from its package manager, and a build that only
    looked in `.tools` would fail inside the container with a path that names a
    directory nobody has.  Looking in both places, in that order, means the same
    script works on a machine with the vendored copy and in the image without it.
    """
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return candidates[-1]


QEMU = first_existing(
    os.path.join(TOOLS, "sysroot", "usr", "bin", "qemu-system-x86_64"),
    shutil.which("qemu-system-x86_64") or "",
)
QEMU_DATA = first_existing(
    os.path.join(TOOLS, "sysroot", "usr", "share", "qemu"),
    "/usr/share/qemu",
)
OVMF = first_existing(
    os.path.join(TOOLS, "sysroot", "usr", "share", "OVMF", "OVMF_CODE_4M.fd"),
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/qemu/OVMF.fd",
)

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
        # Only when there is a vendored QEMU to point at.  Setting this to a
        # directory that does not exist is harmless but confusing, and inside the
        # build image the system libraries are the right ones.
        vendored_libs = os.path.join(TOOLS, "sysroot", "usr", "lib", "x86_64-linux-gnu")
        if os.path.isdir(vendored_libs):
            env["LD_LIBRARY_PATH"] = vendored_libs
        vendored_modules = os.path.join(vendored_libs, "qemu")
        if os.path.isdir(vendored_modules):
            env["QEMU_MODULE_DIR"] = vendored_modules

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

    def read_reply(self, timeout=1.0):
        """Read whatever the monitor has to say, discarding it.

        Commands are acknowledged with a prompt; waiting for it is what keeps
        the next command from being sent before this one was processed.
        """
        self.socket.settimeout(timeout)
        try:
            return self.socket.recv(65536)
        except (socket.timeout, OSError):
            return b""

    def send(self, command, wait=0.25):
        self.socket.sendall((command + "\n").encode())
        if wait:
            time.sleep(wait)

    def press(self, combination):
        """Send one key, or a chord like `ctrl-esc`.

        `sendkey` takes QEMU's own key names and understands `-` as a chord, so
        this is a thin pass through - but it exists so a test can say what it
        means instead of typing the characters of the name.
        """
        self.send(f"sendkey {combination}", wait=0.12)
        time.sleep(0.25)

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

    def move_to(self, x, y, settle=0.45):
        """Put the pointer at an absolute position.

        `mouse_move` in the QEMU monitor injects *relative* movement, because
        that is what a PS/2 mouse reports.  Two consequences shape this:

        * To reach an absolute position the pointer is first driven far past the
          top left corner, where the guest's driver clamps it to (0, 0), and then
          moved by exactly the offset wanted.
        * The controller's queue is one packet deep, so moves sent faster than
          the guest reads them are dropped.  Each step therefore waits for the
          guest to catch up, and the step size stays well inside the 255 pixel
          range one packet can carry.
        """
        # A large jump is split by QEMU into many 127 pixel packets, which then
        # take a while to drain; the wait has to cover the whole burst or the
        # next move is swallowed by the tail of this one.
        self.send("mouse_move -4000 -4000")
        time.sleep(max(settle, 2.5))
        # Deliberately small steps: a lost packet then costs a few pixels rather
        # than the whole move.
        remaining_x, remaining_y = x, y
        while remaining_x or remaining_y:
            step_x = max(-40, min(40, remaining_x))
            step_y = max(-60, min(60, remaining_y))
            # Read the reply before the next move: the monitor processes commands
            # one at a time, and this also paces them to the guest's polling.
            self.send(f"mouse_move {step_x} {step_y}", wait=0.0)
            self.read_reply()
            remaining_x -= step_x
            remaining_y -= step_y
            time.sleep(settle)

    def click(self, x, y):
        """Move the pointer to a position and click there."""
        self.move_to(x, y)
        self.send("mouse_button 1")
        time.sleep(0.3)
        self.send("mouse_button 0")
        time.sleep(0.8)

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
    parser.add_argument(
        "--press", action="append", default=[],
        help="press a key or chord, such as ctrl-esc; may be repeated",
    )
    parser.add_argument(
        "--click", action="append", default=[],
        help="click at X,Y before taking the screenshot; may be repeated",
    )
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
            if line:
                session.type_line(line)
        for combination in arguments.press:
            session.press(combination)
        for click in arguments.click:
            x, y = click.split(",")
            session.click(int(x), int(y))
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
