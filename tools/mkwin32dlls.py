#!/usr/bin/env python3
"""Generate the Win32 DLLs from the subsystem's export tables.

KOSMOS implements the Win32 API in the kernel.  A program still has to be able
to call it the way Windows programs always have - through the import table of a
DLL - and a system without DLLs on disk is not a system anyone recognises.

So the DLLs are real PE32+ files, generated here from the single source of
truth: the export tables in `subsys/win32/src/modules.rs`.  Each exported
function is an eight byte thunk:

    mov eax, <id>
    int 0x80
    ret

which is exactly what a call into the kernel looks like.  The id is patched by
the loader, which knows the real one, so a DLL and the kernel cannot drift out
of step: the name is what binds them.

# Why generate rather than compile

A DLL built by a compiler would carry a CRT, a startup routine and a
relocation table it does not need.  These images contain nothing but the thunks
and an export directory, which makes them a few kilobytes and makes what they do
obvious to anyone who opens one.

# Layout

    .text   thunks, then the export directory, then the names
"""

import argparse
import os
import re
import struct
import sys

# PE constants.
MACHINE_AMD64 = 0x8664
OPTIONAL_MAGIC_PE32_PLUS = 0x20B
SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x200
SUBSYSTEM_WINDOWS_GUI = 2

IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_FILE_DLL = 0x2000

# The base the loader maps a DLL at.  The images contain no absolute addresses,
# so they run wherever they are put; this value only has to be inside user
# space and distinct per module.
DLL_BASE = 0x0000_0080_1000_0000
DLL_STRIDE = 0x0010_0000

# `mov eax, imm32; int 0x80; ret`
THUNK_SIZE = 8
THUNK_PREFIX = b"\xB8"
THUNK_SUFFIX = b"\xCD\x80\xC3"

# `mov eax, 1; ret` - what DllMain returns when the loader calls it.
DLLMAIN = b"\xB8\x01\x00\x00\x00\xC3"

EXPORT_PATTERN = re.compile(r'(?:fp_)?export!\(\s*"([^"]+)"\s*,\s*([^)]+)\)')
MODULE_PATTERN = re.compile(r'static\s+([A-Z0-9_]+)\s*:\s*&\[Export\]\s*=\s*&\[(.*?)\n\];', re.S)
TABLE_PATTERN = re.compile(r'\(\s*"([^"]+)"\s*,\s*([A-Z0-9_]+)\s*\)')


def parse_modules(source_path):
    """Read the export tables out of `modules.rs`.

    Returns a list of `(module_name, [export_names])` in table order.  Order
    does not matter to the loader - it binds by name and patches the id - but
    keeping it stable makes the generated files byte for byte reproducible.
    """
    with open(source_path, "r", encoding="utf-8") as handle:
        text = handle.read()

    tables = {}
    for name, body in MODULE_PATTERN.findall(text):
        exports = [export for export, _ in EXPORT_PATTERN.findall(body)]
        if exports:
            tables[name] = exports

    if not tables:
        raise SystemExit(f"mkwin32dlls: no export tables found in {source_path}")

    # The module order comes from the `MODULES` table at the end of the file.
    modules = []
    for module, table in TABLE_PATTERN.findall(text):
        if table in tables:
            modules.append((module, tables[table]))
        else:
            raise SystemExit(f"mkwin32dlls: {module} refers to unknown table {table}")

    if not modules:
        raise SystemExit(f"mkwin32dlls: no module list found in {source_path}")
    return modules


def align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def build_image(module, exports, index):
    """Build the bytes of one DLL."""
    image_base = DLL_BASE + index * DLL_STRIDE
    dll_name = f"{module.upper()}.dll"

    # The section content, built up in one pass so every offset is known before
    # anything is written.
    content = bytearray()

    # DllMain, then one thunk per export.
    entry_offset = len(content)
    content += DLLMAIN
    while len(content) % 8:
        content += b"\x90"

    thunk_offsets = []
    for ordinal, _ in enumerate(exports):
        thunk_offsets.append(len(content))
        # The id is a placeholder: the loader writes the real one, because it is
        # the kernel that owns the numbering.
        content += THUNK_PREFIX + struct.pack("<I", ordinal) + THUNK_SUFFIX

    # Export directory.
    directory_offset = len(content)
    content += b"\x00" * 40

    name_offsets = []
    name_rva = None
    # The DLL's own name, which the loader compares against the import table.
    dll_name_offset = len(content)
    content += dll_name.encode("ascii") + b"\x00"

    function_name_offsets = []
    for export in exports:
        function_name_offsets.append(len(content))
        content += export.encode("ascii") + b"\x00"
    while len(content) % 4:
        content += b"\x00"

    # AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals.
    functions_offset = len(content)
    for offset in thunk_offsets:
        content += struct.pack("<I", SECTION_RVA + offset)

    names_offset = len(content)
    for offset in function_name_offsets:
        content += struct.pack("<I", SECTION_RVA + offset)

    ordinals_offset = len(content)
    for ordinal in range(len(exports)):
        content += struct.pack("<H", ordinal)

    # Fill in the export directory now that every address is known.
    directory = struct.pack(
        "<IIHHIIIIIII",
        0,  # Characteristics
        0,  # TimeDateStamp: reproducible builds beat a timestamp nobody reads
        0,  # MajorVersion
        0,  # MinorVersion
        SECTION_RVA + dll_name_offset,  # Name
        1,  # Base: ordinals start at one, as Windows does
        len(exports),  # NumberOfFunctions
        len(exports),  # NumberOfNames
        SECTION_RVA + functions_offset,
        SECTION_RVA + names_offset,
        SECTION_RVA + ordinals_offset,
    )
    content[directory_offset : directory_offset + 40] = directory

    # The section must be a whole number of file alignment units on disk, but the
    # virtual size is the real length.
    virtual_size = len(content)
    raw_size = align(virtual_size, FILE_ALIGNMENT)
    content += b"\x00" * (raw_size - virtual_size)

    headers = build_headers(
        image_base=image_base,
        entry_rva=SECTION_RVA + entry_offset,
        section_size=virtual_size,
        raw_size=raw_size,
        export_rva=SECTION_RVA + directory_offset,
        export_size=40,
    )
    return bytes(headers) + bytes(content)


SECTION_RVA = 0x1000


def build_headers(image_base, entry_rva, section_size, raw_size, export_rva, export_size):
    """DOS header, PE header and one section header."""
    headers = bytearray(0x200)

    # DOS header: only the two fields a loader reads.
    struct.pack_into("<H", headers, 0x00, 0x5A4D)  # "MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)  # e_lfanew

    offset = 0x40
    headers[offset : offset + 4] = b"PE\x00\x00"
    offset += 4

    # COFF file header.
    characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL
    struct.pack_into(
        "<HHIIIHH",
        headers,
        offset,
        MACHINE_AMD64,
        1,  # NumberOfSections
        0,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        240,  # SizeOfOptionalHeader, PE32+
        characteristics,
    )
    offset += 20

    # Optional header, PE32+.
    size_of_image = align(SECTION_RVA + section_size, SECTION_ALIGNMENT)
    struct.pack_into(
        "<HBBIIIII",
        headers,
        offset,
        OPTIONAL_MAGIC_PE32_PLUS,
        0,  # MajorLinkerVersion
        0,  # MinorLinkerVersion
        raw_size,  # SizeOfCode
        0,  # SizeOfInitializedData
        0,  # SizeOfUninitializedData
        entry_rva,  # AddressOfEntryPoint
        SECTION_RVA,  # BaseOfCode
    )
    offset += 24

    struct.pack_into("<Q", headers, offset, image_base)
    offset += 8
    struct.pack_into("<II", headers, offset, SECTION_ALIGNMENT, FILE_ALIGNMENT)
    offset += 8
    struct.pack_into("<HHHHHHI", headers, offset, 6, 0, 0, 0, 6, 0, 0)
    offset += 16
    # SizeOfImage, SizeOfHeaders, CheckSum, Subsystem, DllCharacteristics.
    # DllCharacteristics is zero on purpose: a DLL that cannot be relocated must
    # not ask to be, and these images have no relocation table.
    struct.pack_into(
        "<IIIHH", headers, offset, size_of_image, 0x200, 0, SUBSYSTEM_WINDOWS_GUI, 0
    )
    offset += 16
    # Stack and heap reserve/commit.  A DLL has no stack of its own, but the
    # fields must be present and non-zero for some loaders.
    struct.pack_into("<QQQQ", headers, offset, 0x100000, 0x1000, 0x100000, 0x1000)
    offset += 32
    struct.pack_into("<I", headers, offset, 0)  # LoaderFlags
    offset += 4
    struct.pack_into("<I", headers, offset, 16)  # NumberOfRvaAndSizes
    offset += 4

    # Data directories: export first, the rest zero.
    struct.pack_into("<II", headers, offset, export_rva, export_size)
    offset += 8
    offset += 15 * 8

    assert offset == 0x40 + 4 + 20 + 240, f"optional header size is {offset:#x}"

    # Section header.
    headers[offset : offset + 8] = b".text\x00\x00\x00"
    struct.pack_into(
        "<IIIIIIHHI",
        headers,
        offset + 8,
        section_size,  # VirtualSize
        SECTION_RVA,  # VirtualAddress
        raw_size,  # SizeOfRawData
        FILE_ALIGNMENT,  # PointerToRawData
        0,  # PointerToRelocations
        0,  # PointerToLinenumbers
        0,  # NumberOfRelocations
        0,  # NumberOfLinenumbers
        0x6000_0020,  # CODE | EXECUTE | READ
    )
    return headers


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--modules", required=True, help="path to subsys/win32/src/modules.rs")
    parser.add_argument("--output", required=True, help="directory to write the DLLs into")
    parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args(argv)

    modules = parse_modules(arguments.modules)
    os.makedirs(arguments.output, exist_ok=True)

    total = 0
    for index, (module, exports) in enumerate(modules):
        image = build_image(module, exports, index)
        path = os.path.join(arguments.output, f"{module.upper()}.DLL")
        with open(path, "wb") as handle:
            handle.write(image)
        total += len(exports)
        if arguments.verbose:
            print(f"  {os.path.basename(path)}: {len(exports)} exports, {len(image)} bytes")

    print(f"{len(modules)} DLLs, {total} exports")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
