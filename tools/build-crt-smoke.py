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
    ("msvcrt.dll", 0x300, ["pow", "sqrt", "modf", "_wcmdln", "__winitenv"]),
    ("kernel32.dll", 0x330, ["GetStdHandle", "WriteConsoleW", "ExitProcess", "GetModuleHandleA", "GetProcAddress"]),
    ("user32.dll", 0x360, ["LoadStringW"]),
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
# Three-level resource tree (RT_STRING, block 1, en-US), with string ID 0
# containing "Win". The offsets in directory entries are relative to its root.
while len(payload) % 4:
    payload.append(0)
resource = len(payload)
for offset, key in [(0, 6), (24, 1), (48, 1033)]:
    destination = offset + 24
    if offset < 48:
        destination |= 0x80000000
    payload.extend(struct.pack("<IIHHHHII", 0, 0, 0, 0, 0, 1, key, destination))
string_block = struct.pack("<H", 3) + "Win".encode("utf-16le") + bytes(30)
payload.extend(struct.pack("<4I", 0x1000 + resource + 88, len(string_block), 0, 0))
payload.extend(string_block)
size = len(payload)
raw = pe.align(size, 512)
header = pe.build_headers(0x8000000000, 0x1000, size, raw, 0, 0)
struct.pack_into("<H", header, 0x56, 0x22) # executable, not a DLL
struct.pack_into("<II", header, 0xd0, 0x1000 + d, directory_len)
struct.pack_into("<II", header, 0xd8, 0x1000 + resource, len(payload) - resource)
Path(sys.argv[1]).write_bytes(header + payload + bytes(raw - size))
