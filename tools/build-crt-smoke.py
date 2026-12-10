#!/usr/bin/env python3
"""Build a no-CRT AMD64 PE regression fixture using GNU binutils."""

from pathlib import Path
import subprocess
import tempfile
import sys
import struct
import mkwin32dlls as pe

if len(sys.argv) != 2:
    raise SystemExit("usage: build-crt-smoke.py <output.exe>")
with tempfile.TemporaryDirectory() as work:
    asm = Path(__file__).with_name("crt-smoke.s")
    obj = Path(work) / "crt-smoke.o"
    raw = Path(work) / "crt-smoke.bin"
    subprocess.run(["as", "--64", str(asm), "-o", str(obj)], check=True)
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(obj), str(raw)], check=True)
    payload = bytearray(raw.read_bytes())
d = len(payload)
groups = [
    ("msvcrt.dll", 0x600, ["pow", "sqrt", "modf", "_wcmdln", "__winitenv"]),
    ("kernel32.dll", 0x630, ["GetStdHandle", "WriteConsoleW", "ExitProcess", "GetModuleHandleA", "GetProcAddress"]),
    ("user32.dll", 0x660, ["LoadStringW", "CallWindowProcW", "CreateDialogParamW", "SendDlgItemMessageW", "GetMessageW", "DispatchMessageW"]),
]
directory_len = (len(groups) + 1) * 20
payload.extend(bytes(directory_len))
for idx, (dll, iat, names) in enumerate(groups):
    name_rva = 0x1000 + len(payload)
    payload.extend(dll.encode() + b"\0")
    for slot, sym in enumerate(names):
        struct.pack_into("<Q", payload, iat + slot*8, 0x1000 + len(payload))
        payload.extend(b"\0\0" + sym.encode() + b"\0")
    struct.pack_into("<5I", payload, d + idx*20, 0, 0, 0, name_rva, 0x1000 + iat)
# Root has RT_DIALOG and RT_STRING. Each contains one numeric entry and
# one language, followed by its data leaf.
while len(payload) % 4:
    payload.append(0)
resource = len(payload)
def directory(entries):
    payload.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)))
    for key, destination in entries:
        payload.extend(struct.pack("<II", key, destination))

def utf16(text):
    return text.encode("utf-16le") + b"\0\0"

dialog = bytearray(struct.pack("<IIHhhhhHH", 0x10000000, 0, 1, 0, 0, 100, 60, 0, 0))
dialog.extend(utf16("Win32 smoke"))
dialog.extend(bytes(-len(dialog) % 4))
dialog.extend(struct.pack("<IIhhhhHHH", 0x50010000, 0, 4, 8, 36, 16, 201, 0xffff, 0x80))
dialog.extend(utf16("Click"))
dialog.extend(b"\0\0")
strings = struct.pack("<H", 3) + "Win".encode("utf-16le") + bytes(30)

high = 0x80000000
directory([(5, high | 32), (6, high | 80)])
directory([(102, high | 56)])
directory([(1033, 128)])
directory([(1, high | 104)])
directory([(1033, 144)])
payload.extend(struct.pack("<4I", 0x1000 + resource + 160, len(dialog), 0, 0))
payload.extend(struct.pack("<4I", 0x1000 + resource + 160 + len(dialog), len(strings), 0, 0))
payload.extend(dialog)
payload.extend(strings)
size = len(payload)
raw = pe.align(size, 512)
header = pe.build_headers(0x8000000000, 0x1000, size, raw, 0, 0)
struct.pack_into("<H", header, 0x56, 0x22) # executable, not a DLL
struct.pack_into("<II", header, 0xd0, 0x1000 + d, directory_len)
struct.pack_into("<II", header, 0xd8, 0x1000 + resource, len(payload) - resource)
Path(sys.argv[1]).write_bytes(header + payload + bytes(raw - size))
