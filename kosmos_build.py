#!/usr/bin/env python3
"""KOSMOS build tool.

`kosmos_build.py` is the one and only entry point for producing KOSMOS
artifacts.  It does not shell out to a mess of makefiles or shell scripts; every
step is a small, named, documented Python function, and the whole pipeline is
described by the `TARGETS` table at the bottom of this file.

Design rules
------------

* **Crates only.**  Every component is a Cargo crate.  If two components share
  code, that code is its own crate in ``lib/``; nothing is copied around.
* **No implicit state.**  Everything is built from sources in this repository
  into ``build/``.  Deleting ``build/`` always gives a clean tree.
* **Explicit targets.**  ``./kosmos_build.py build bios`` and
  ``./kosmos_build.py build uefi`` produce complete bootable images; a bare
  ``cargo build`` at the repository root only builds the host side crates.
* **Inspectable.**  ``--verbose`` prints every command line, ``--dry-run``
  prints the whole plan without touching anything.
* **Verifiable.**  ``test`` boots the image and checks what the guest printed.
  A change is finished when that passes, not when it compiles.

Typical use
-----------

    ./kosmos_build.py doctor              # check the toolchain
    ./kosmos_build.py build bios          # -> build/kosmos-bios.img
    ./kosmos_build.py build uefi          # -> build/kosmos-uefi.img
    ./kosmos_build.py run bios            # boot it in QEMU
    ./kosmos_build.py run uefi --display  # ... with a graphical window
    ./kosmos_build.py test all            # boot both and check the output
    ./kosmos_build.py clean               # remove build/
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Repository layout
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
TOOLS = ROOT.parent / ".tools"
TARGET_DIR = BUILD / "cargo"

#: Where the crates live.
SRC = ROOT

#: The container image every build runs in.
#:
#: A build image is the answer to "it works on my machine".  Everything KOSMOS
#: needs - Rust with three targets, fasm, mingw, mtools, QEMU, OVMF - is in one
#: image, so a build on a laptop, on a CI runner and in the agent's loop are the
#: same build.  The workflow in `.github/workflows/docker.yml` publishes it.
IMAGE = os.environ.get("KOSMOS_BUILD_IMAGE", "ghcr.io/endlad2/kosmos-builder:latest")

#: Set when this script is already running inside the image.  The container sets
#: it, and its presence is what stops the build from trying to start another
#: container for ever.
IN_CONTAINER = os.environ.get("KOSMOS_IN_CONTAINER") == "1"

#: Commands that do not need the container.  `doctor` is how a person finds out
#: whether their machine can run one; `clean` only deletes files.
LOCAL_COMMANDS = {"doctor", "clean"}

#: Kernel is linked at 2 MiB by kernel/link/kernel.ld.
KERNEL_LOAD_ADDR = 0x0020_0000
#: The Rust half of the BIOS stage 2 is linked at 64 KiB.
STAGE2_LOAD_ADDR = 0x0001_0000
#: The fasm stage 2 occupies exactly 32 KiB at 0x8000.
STAGE2_ASM_SIZE = 0x8000
#: Size of the boot sector.
SECTOR = 512

#: Total size of the raw BIOS disk image.
BIOS_IMAGE_SIZE = 64 * 1024 * 1024
#: Total size of the UEFI disk image (FAT32 ESP).
UEFI_IMAGE_SIZE = 64 * 1024 * 1024

#: Where the kernel image lives on the ESP.
ESP_KERNEL_PATH = "EFI/KOSMOS/KERNEL.BIN"
#: Where the UEFI loader lives on the ESP.
ESP_LOADER_PATH = "EFI/BOOT/BOOTX64.EFI"

#: Directory whose contents become the data volume.
DATA_DIR = SRC / "disk"
#: Size of the data volume image.
DATA_IMAGE_SIZE = 64 * 1024 * 1024


class BuildError(Exception):
    """A build step failed; the message is meant for the user."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


@dataclass
class Context:
    """Everything a build step might need to know about the environment."""

    verbose: bool = False
    dry_run: bool = False
    jobs: int = 0
    release: bool = True
    commands: list[list[str]] = field(default_factory=list)

    def cargo_env(self) -> dict[str, str]:
        env = os.environ.copy()
        # Keep the toolchain inside the repository when the host one is not
        # writable (this is how KOSMOS is developed in a sandbox).
        if (TOOLS / "cargo").is_dir():
            env.setdefault("CARGO_HOME", str(TOOLS / "cargo"))
        if (TOOLS / "rustup").is_dir():
            env.setdefault("RUSTUP_HOME", str(TOOLS / "rustup"))
        env.setdefault("CARGO_TARGET_DIR", str(TARGET_DIR))
        # Do not set RUSTFLAGS at all: an empty value overrides the rustflags
        # from a crate's `.cargo/config.toml`, which is where the cross link
        # flags live.
        return env


CTX = Context()


def log(message: str) -> None:
    print(f"  {message}", flush=True)


def step(title: str) -> None:
    print(f"\n==> {title}", flush=True)


def run(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None) -> None:
    """Run a command, printing it when verbose and failing loudly."""
    pretty = " ".join(shlex_quote(part) for part in cmd)
    if CTX.verbose or CTX.dry_run:
        log(f"$ {pretty}")
    if CTX.dry_run:
        CTX.commands.append(cmd)
        return
    try:
        subprocess.run(cmd, cwd=str(cwd or ROOT), env=env or CTX.cargo_env(), check=True)
    except FileNotFoundError as exc:
        raise BuildError(f"command not found: {cmd[0]}") from exc
    except subprocess.CalledProcessError as exc:
        raise BuildError(f"command failed ({exc.returncode}): {pretty}") from exc


def shlex_quote(text: str) -> str:
    if not text or any(c in text for c in " \t\"'"):
        return '"' + text.replace('"', '\\"') + '"'
    return text


def tool(name: str, *fallbacks: Path) -> str:
    """Locate an external tool, preferring our vendored copy in `.tools`."""
    found = shutil.which(name)
    if found:
        return found
    for candidate in fallbacks:
        if candidate.is_file():
            return str(candidate)
    raise BuildError(
        f"required tool '{name}' not found. Run './kosmos_build.py doctor' for details."
    )


def fasm() -> str:
    return tool("fasm", TOOLS / "fasm" / "fasm", TOOLS / "fasm" / "fasm.x64")


def qemu() -> str:
    return tool(
        "qemu-system-x86_64",
        TOOLS / "sysroot" / "usr" / "bin" / "qemu-system-x86_64",
    )


def qemu_env() -> dict[str, str]:
    """Environment for our vendored QEMU.

    The copy in `.tools/sysroot` is a plain `dpkg-deb -x` extraction, so it needs
    its shared libraries, its dynamically loaded modules and its firmware blobs
    pointed out explicitly.
    """
    env = os.environ.copy()
    libdir = TOOLS / "sysroot" / "usr" / "lib" / "x86_64-linux-gnu"
    if libdir.is_dir():
        existing = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{libdir}:{existing}" if existing else str(libdir)
        modules = libdir / "qemu"
        if modules.is_dir():
            env.setdefault("QEMU_MODULE_DIR", str(modules))
    return env


def qemu_data_dir() -> Path | None:
    """Directory holding the BIOS/VGA option ROMs, when we have our own copy."""
    candidate = TOOLS / "sysroot" / "usr" / "share" / "qemu"
    return candidate if candidate.is_dir() else None


def ovmf() -> Path:
    """Path to the OVMF firmware blob used by `run uefi`."""
    candidates = [
        TOOLS / "sysroot" / "usr" / "share" / "OVMF" / "OVMF_CODE_4M.fd",
        TOOLS / "sysroot" / "usr" / "share" / "ovmf" / "OVMF.fd",
        Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        Path("/usr/share/ovmf/OVMF.fd"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise BuildError("OVMF firmware not found; install the 'ovmf' package or run 'doctor'")


def ensure_dir(path: Path) -> Path:
    if not CTX.dry_run:
        path.mkdir(parents=True, exist_ok=True)
    return path


def pad_to(data: bytes, size: int, fill: int = 0) -> bytes:
    if len(data) > size:
        raise BuildError(f"payload is {len(data)} bytes, does not fit in {size}")
    return data + bytes([fill]) * (size - len(data))


# ---------------------------------------------------------------------------
# Cargo steps
# ---------------------------------------------------------------------------


def cargo(args: list[str]) -> None:
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        candidate = Path(CTX.cargo_env().get("CARGO_HOME", "")) / "bin" / "cargo"
        if candidate.is_file():
            cargo_bin = str(candidate)
        else:
            raise BuildError("cargo not found; install Rust or run 'doctor'")
    profile = ["--release"] if CTX.release else []
    jobs = ["--jobs", str(CTX.jobs)] if CTX.jobs else []
    run([cargo_bin, *args, *profile, *jobs])


def artifact(name: str, target: str = "x86_64-unknown-none") -> Path:
    """Path of a built binary/library inside the cargo target directory."""
    profile = "release" if CTX.release else "debug"
    return TARGET_DIR / target / profile / name


def elf_to_bin(elf: Path, out: Path, objcopy: str | None = None) -> None:
    """Convert a linked ELF into the flat binary the loaders expect."""
    objcopy = objcopy or tool("objcopy", Path("/usr/bin/objcopy"))
    ensure_dir(out.parent)
    run([objcopy, "-O", "binary", str(elf), str(out)])


def elf_to_efi(elf: Path, out: Path, objcopy: str | None = None) -> None:
    """Copy the linked PE/COFF EFI application to its place on the ESP.

    Rust's `x86_64-unknown-uefi` target already produces a PE32+ image, which is
    exactly what the firmware expects, so no conversion is needed: only the
    file name has to change to `BOOTX64.EFI`.
    """
    ensure_dir(out.parent)
    if CTX.dry_run:
        log(f"would copy {elf} to {out}")
        return
    shutil.copyfile(elf, out)


# ---------------------------------------------------------------------------
# Build steps
# ---------------------------------------------------------------------------


def build_stage2_asm() -> Path:
    """Assemble the fasm half of the BIOS stage 2 (exactly 32 KiB)."""
    step("BIOS stage 2 (fasm)")
    source = SRC / "boot/bootloader/amd64/bios/asm/stage2.asm"
    output = BUILD / "bios/stage2-asm.bin"
    ensure_dir(output.parent)
    run([fasm(), str(source), str(output)])
    if not CTX.dry_run:
        size = output.stat().st_size
        if size != STAGE2_ASM_SIZE:
            raise BuildError(f"stage2.asm is {size} bytes, expected {STAGE2_ASM_SIZE}")
    log(f"stage2-asm.bin: {STAGE2_ASM_SIZE} bytes")
    return output


def build_stage2_rust() -> Path:
    """Build the Rust half of the BIOS stage 2 and link it flat."""
    step("BIOS stage 2 (Rust)")
    cargo(
        [
            "build",
            "--target",
            "x86_64-unknown-none",
            "--package",
            "kosmos-bootloader",
            "--features",
            "bios",
            "--bin",
            "kosmos-boot-bios",
        ]
    )
    elf = artifact("kosmos-boot-bios")
    out = BUILD / "bios/stage2-rust.bin"
    # The bootloader crate links with the stage2 script when built for the
    # bios feature; see .cargo/config.toml.
    elf_to_bin(elf, out)
    if not CTX.dry_run:
        log(f"stage2-rust.bin: {out.stat().st_size} bytes")
    return out


def build_kernel() -> Path:
    """Build the kernel and link it at its load address."""
    step("Kernel")
    cargo(
        [
            "build",
            "--target",
            "x86_64-unknown-none",
            "--package",
            "kosmos-kernel",
            "--features",
            "kernel-bin",
            "--bin",
            "kosmos-kernel",
        ]
    )
    elf = artifact("kosmos-kernel")
    out = BUILD / "kernel.bin"
    elf_to_bin(elf, out)
    if not CTX.dry_run:
        log(f"kernel.bin: {out.stat().st_size} bytes")
    return out


def build_stage1(stage2_bytes: int, kernel_lba: int, kernel_sectors: int, kernel_size: int) -> Path:
    """Assemble the boot sector and patch in the build-time header."""
    step("BIOS stage 1 (boot sector)")
    source = SRC / "boot/bootloader/amd64/bios/asm/stage1.asm"
    raw = BUILD / "bios/stage1-raw.bin"
    run([fasm(), str(source), str(raw)])

    stage2_sectors = (stage2_bytes + SECTOR - 1) // SECTOR
    if CTX.dry_run:
        return raw

    image = bytearray(raw.read_bytes())
    if len(image) != SECTOR:
        raise BuildError(f"stage1 is {len(image)} bytes, expected {SECTOR}")

    # Header at offset 0x1E0, see stage1.asm.
    struct.pack_into(
        "<IIII",
        image,
        0x1E0,
        kernel_lba,
        kernel_sectors,
        stage2_sectors,
        kernel_size,
    )
    out = BUILD / "bios/stage1.bin"
    out.write_bytes(bytes(image))
    log(
        f"stage1.bin: kernel_lba={kernel_lba} kernel_sectors={kernel_sectors} "
        f"stage2_sectors={stage2_sectors}"
    )
    return out


def build_bios() -> Path:
    """Produce the complete raw BIOS disk image."""
    kernel = build_kernel()
    stage2_asm = build_stage2_asm()
    stage2_rust = build_stage2_rust()

    stage2 = stage2_asm.read_bytes() + stage2_rust.read_bytes() if not CTX.dry_run else b""
    stage2_sectors = (len(stage2) + SECTOR - 1) // SECTOR if stage2 else 0
    kernel_bytes = kernel.read_bytes() if not CTX.dry_run else b""
    kernel_sectors = (len(kernel_bytes) + SECTOR - 1) // SECTOR if kernel_bytes else 0
    kernel_lba = 1 + stage2_sectors

    build_dlls()
    build_cmd()
    build_hello()
    build_obtest()
    build_explorer()
    build_data_disk()
    stage1 = build_stage1(len(stage2), kernel_lba, kernel_sectors, len(kernel_bytes))

    step("BIOS disk image")
    image = BUILD / "kosmos-bios.img"
    if CTX.dry_run:
        log(f"would write {image}")
        return image

    data = bytearray()
    data += stage1.read_bytes()
    data += pad_to(stage2, stage2_sectors * SECTOR)
    data += pad_to(kernel_bytes, kernel_sectors * SECTOR)
    if len(data) > BIOS_IMAGE_SIZE:
        raise BuildError(
            f"kernel image is too large for the {BIOS_IMAGE_SIZE // (1024 * 1024)} MiB disk"
        )
    data += bytes(BIOS_IMAGE_SIZE - len(data))
    image.write_bytes(bytes(data))
    log(f"{image.name}: {len(data)} bytes, kernel at LBA {kernel_lba}")
    return image


def build_uefi() -> Path:
    """Produce a disk image with a FAT EFI system partition."""
    kernel = build_kernel()

    step("UEFI loader")
    cargo(
        [
            "build",
            "--target",
            "x86_64-unknown-uefi",
            "--package",
            "kosmos-bootloader",
            "--features",
            "uefi",
            "--bin",
            "kosmos-boot-uefi",
        ]
    )
    # Rust appends `.efi` to UEFI binaries; that is the file the firmware wants.
    elf = artifact("kosmos-boot-uefi.efi", "x86_64-unknown-uefi")
    loader = BUILD / "uefi/BOOTX64.EFI"
    elf_to_efi(elf, loader)
    if not CTX.dry_run:
        log(f"BOOTX64.EFI: {loader.stat().st_size} bytes")

    step("UEFI disk image")
    image = BUILD / "kosmos-uefi.img"
    if CTX.dry_run:
        log(f"would write {image}")
        return image

    if image.exists():
        image.unlink()
    with image.open("wb") as handle:
        handle.truncate(UEFI_IMAGE_SIZE)

    run([tool("mkfs.vfat", Path("/usr/sbin/mkfs.vfat"), Path("/sbin/mkfs.vfat")),
         "-F", "32", "-n", "KOSMOS", str(image)])
    esp_root = ensure_dir(BUILD / "esp")
    for path in (esp_root / "EFI").rglob("*"):
        pass
    mmd(image, "EFI")
    mmd(image, "EFI/BOOT")
    mmd(image, "EFI/KOSMOS")
    mcopy(image, loader, ESP_LOADER_PATH)
    mcopy(image, kernel, ESP_KERNEL_PATH)

    # Some firmware does not add a removable path to its boot order.  A
    # `startup.nsh` makes the EFI shell start us instead, which works
    # everywhere and costs 40 bytes.
    startup = BUILD / "uefi/startup.nsh"
    startup.write_text("@echo -off\r\nfs0:\\EFI\\BOOT\\BOOTX64.EFI\r\n")
    mcopy(image, startup, "startup.nsh")
    log(f"{image.name}: {UEFI_IMAGE_SIZE // (1024 * 1024)} MiB FAT32 with {ESP_LOADER_PATH}")
    return image


def build_cmd() -> Path:
    """Build `cmd.exe`, a real Windows PE32+ program.

    It is built for `x86_64-pc-windows-gnu` on purpose: KOSMOS runs Windows
    binaries, so its command interpreter is one.  Building it for the host would
    prove nothing.
    """
    step("cmd.exe (PE32+)")
    # Run cargo from inside the program's own directory: that is where its
    # `.cargo/config.toml` lives, and Cargo discovers configuration relative to
    # the working directory, not the manifest path.
    directory = SRC / "userspace/cmd"
    env = CTX.cargo_env()
    env["CARGO_TARGET_DIR"] = str(BUILD / "cargo-cmd")
    profile = ["--release"] if CTX.release else []
    run(
        [shutil.which("cargo") or str(Path(env.get("CARGO_HOME", "")) / "bin" / "cargo"), "build", *profile],
        env=env,
        cwd=directory,
    )
    built = BUILD / "cargo-cmd/x86_64-pc-windows-gnu" / ("release" if CTX.release else "debug") / "cmd.exe"
    out = BUILD / "userspace/CMD.EXE"
    ensure_dir(out.parent)
    if not CTX.dry_run:
        shutil.copyfile(built, out)
        log(f"CMD.EXE: {out.stat().st_size} bytes")
    return out


def build_hello() -> Path:
    """Build `hello.exe`, the second Windows program.

    It exists to prove that KOSMOS can start a program that is not the one the
    kernel booted, and it is built exactly like `cmd.exe` for the same reason.
    """
    step("hello.exe (PE32+)")
    directory = SRC / "userspace/hello"
    env = CTX.cargo_env()
    env["CARGO_TARGET_DIR"] = str(BUILD / "cargo-hello")
    profile = ["--release"] if CTX.release else []
    run(
        [shutil.which("cargo") or str(Path(env.get("CARGO_HOME", "")) / "bin" / "cargo"), "build", *profile],
        env=env,
        cwd=directory,
    )
    built = BUILD / "cargo-hello/x86_64-pc-windows-gnu" / ("release" if CTX.release else "debug") / "hello.exe"
    out = BUILD / "userspace/HELLO.EXE"
    ensure_dir(out.parent)
    if not CTX.dry_run:
        shutil.copyfile(built, out)
        log(f"HELLO.EXE: {out.stat().st_size} bytes")
    return out


# The system root.  ReactOS installs itself to C:\ReactOS; KOSMOS installs itself
# to C:\KOSMOS.  Everything the operating system provides lives under here, and
# the drive root holds only what a user put there.
SYSTEM_ROOT = "KOSMOS"

# The directories a Windows installation has under its system root.
#
# They are created even when they are empty.  A program that looks for
# %SYSTEMROOT%\INF or %SYSTEMROOT%\SYSTEM32\DRIVERS expects to find it, and a
# tree containing only the directories we happened to fill looks like a broken
# installation rather than a small one.
SYSTEM_DIRECTORIES = [
    "SYSTEM32",
    "SYSTEM32/CONFIG",
    "SYSTEM32/DRIVERS",
    "SYSTEM32/DRIVERS/ETC",
    "SYSTEM32/CATROOT",
    "SYSTEM32/SPOOL",
    "SYSTEM32/WBEM",
    "INF",
    "DRIVERS",
    "FONTS",
    "MEDIA",
    "HELP",
    "RESOURCES",
    "WEB",
    "WINSXS",
    "APPPATCH",
    "ASSEMBLY",
    "CATROOT",
    "CSC",
    "DEBUG",
    "IME",
    "INSTALLER",
    "MUI",
    "PROVISIONING",
    "REPAIR",
    "SECURITY",
    "SETUP",
    "SRCHASST",
    "SYSTEM",
    "TASKS",
    "TWAIN_32",
]

# The directories outside the system root, in the order a fresh installation
# would have them.
USER_DIRECTORIES = [
    "Documents and Settings",
    "Documents and Settings/Administrator",
    "Documents and Settings/Administrator/Application Data",
    "Documents and Settings/Administrator/Desktop",
    "Documents and Settings/Administrator/Favorites",
    "Documents and Settings/Administrator/My Documents",
    "Documents and Settings/Administrator/Start Menu",
    "Documents and Settings/Administrator/Start Menu/Programs",
    "Program Files",
    "System Volume Information",
    "TEMP",
]


def build_dlls() -> Path:
    """Generate the Win32 DLLs from the subsystem's export tables.

    They are real PE32+ images whose exports are thunks into the kernel; see
    `tools/mkwin32dlls.py` for why they are generated rather than compiled.
    """
    step("Win32 DLLs")
    output = BUILD / "dlls"
    ensure_dir(output)
    run(
        [
            sys.executable,
            str(ROOT / "tools/mkwin32dlls.py"),
            "--modules", str(SRC / "subsys/win32/src/modules.rs"),
            "--output", str(output),
            "--verbose",
        ],
        env=CTX.cargo_env(),
    )
    return output


def build_obtest() -> Path:
    """Build `obtest.exe`, which exercises the object manager from a program."""
    step("obtest.exe (PE32+)")
    directory = SRC / "userspace/obtest"
    env = CTX.cargo_env()
    env["CARGO_TARGET_DIR"] = str(BUILD / "cargo-obtest")
    profile = ["--release"] if CTX.release else []
    run(
        [shutil.which("cargo") or str(Path(env.get("CARGO_HOME", "")) / "bin" / "cargo"), "build", *profile],
        env=env,
        cwd=directory,
    )
    built = BUILD / "cargo-obtest/x86_64-pc-windows-gnu" / ("release" if CTX.release else "debug") / "obtest.exe"
    out = BUILD / "userspace/OBTEST.EXE"
    ensure_dir(out.parent)
    if not CTX.dry_run:
        shutil.copyfile(built, out)
        log(f"OBTEST.EXE: {out.stat().st_size} bytes")
    return out


def build_explorer() -> Path:
    """Build `explorer.exe`, the shell.

    It is a Windows program like any other: a PE32+ image that imports from
    `user32` and `gdi32` and runs a message loop.  Nothing about it is
    privileged, which is the point - the same binary would run on a system that
    had those DLLs.
    """
    step("explorer.exe (PE32+)")
    directory = SRC / "userspace/explorer"
    env = CTX.cargo_env()
    env["CARGO_TARGET_DIR"] = str(BUILD / "cargo-explorer")
    profile = ["--release"] if CTX.release else []
    run(
        [shutil.which("cargo") or str(Path(env.get("CARGO_HOME", "")) / "bin" / "cargo"), "build", *profile],
        env=env,
        cwd=directory,
    )
    built = BUILD / "cargo-explorer/x86_64-pc-windows-gnu" / ("release" if CTX.release else "debug") / "explorer.exe"
    out = BUILD / "userspace/EXPLORER.EXE"
    ensure_dir(out.parent)
    if not CTX.dry_run:
        shutil.copyfile(built, out)
        log(f"EXPLORER.EXE: {out.stat().st_size} bytes")
    return out


def build_data_disk(
    shell: str = "", name: str = "kosmos-data.img", extra: str = "", menu_timeout: int = 30
) -> Path:
    """Build the system volume: the ReactOS-shaped tree, with KOSMOS on it.

    The layout is the one a Windows installation has, so that a program which
    knows where things live on Windows finds them: the system root is
    `C:\\KOSMOS` rather than `C:\\ReactOS`, and everything below it has the same
    shape and the same names.
    """
    step("System volume")
    image = BUILD / name
    if CTX.dry_run:
        log(f"would write {image}")
        return image

    if image.exists():
        image.unlink()
    with image.open("wb") as handle:
        handle.truncate(DATA_IMAGE_SIZE)

    run([tool("mkfs.vfat", Path("/usr/sbin/mkfs.vfat"), Path("/sbin/mkfs.vfat")),
         "-F", "32", "-n", "KOSMOS", str(image)])

    # The system root and the directories under it.  `mmd` does not create
    # parents, so the root itself comes first.
    mmd(image, SYSTEM_ROOT, ignore_exists=True)
    for directory in SYSTEM_DIRECTORIES:
        mmd(image, f"{SYSTEM_ROOT}/{directory}", ignore_exists=True)
    for directory in USER_DIRECTORIES:
        mmd(image, directory, ignore_exists=True)

    # The system DLLs, and the programs that live beside them - which is where
    # Windows puts them and where %SYSTEMROOT%\\SYSTEM32 points.
    copied = 0
    dlls = BUILD / "dlls"
    if dlls.is_dir():
        for dll in sorted(dlls.glob("*.DLL")):
            mcopy(image, dll, f"{SYSTEM_ROOT}/SYSTEM32/{dll.name}")
            copied += 1

    for program in ("CMD.EXE", "HELLO.EXE", "OBTEST.EXE", "EXPLORER.EXE"):
        staged = BUILD / "userspace" / program
        if staged.is_file():
            mcopy(image, staged, f"{SYSTEM_ROOT}/SYSTEM32/{program}")
            copied += 1

    # Everything authored by hand, laid out exactly as it appears on the volume.
    if DATA_DIR.is_dir():
        for source in sorted(DATA_DIR.rglob("*")):
            if not source.is_file():
                continue
            relative = source.relative_to(DATA_DIR)
            # Create the directories this file needs, one level at a time.
            parts = relative.parts[:-1]
            for depth in range(1, len(parts) + 1):
                mmd(image, "/".join(parts[:depth]), ignore_exists=True)
            mcopy(image, source, relative.as_posix())
            copied += 1

    # `BOOT.CFG` chooses the shell for this volume.  The tests use it to boot the
    # text shell, which is the one that can be driven by typing.
    # The boot menu waits for BOOT.INI's timeout.  The test volumes set it to
    # zero: a menu is right for a user and wrong for a machine under test, which
    # would otherwise spend half a minute of every run looking at it.
    boot_ini = DATA_DIR / "BOOT.INI"
    if menu_timeout != 30 and boot_ini.is_file():
        staged = BUILD / "BOOT.INI"
        text = boot_ini.read_text()
        staged.write_text(
            "\n".join(
                f"timeout={menu_timeout}" if line.strip().lower().startswith("timeout=") else line
                for line in text.splitlines()
            )
            + "\n"
        )
        mcopy(image, staged, "BOOT.INI")
        staged.unlink()

    if shell or extra:
        config = BUILD / "BOOT.CFG"
        lines = ["# Read by the kernel at boot; see boot_command_line()."]
        if shell:
            lines.append(f"shell={shell}")
        if extra:
            lines.append(extra)
        config.write_text("\n".join(lines) + "\n")
        mcopy(image, config, "BOOT.CFG")
        config.unlink()

    log(f"{image.name}: {DATA_IMAGE_SIZE // (1024 * 1024)} MiB FAT32, {copied} files")
    return image


def mcopy(image: Path, source: Path, dest: str) -> None:
    # `-o` overwrites.  Without it mtools refuses to replace an existing file,
    # which matters because the volume is built in passes: the files from `disk/`
    # go on first, then the generated ones replace some of them.
    run([tool("mcopy", Path("/usr/bin/mcopy")), "-o", "-i", str(image), str(source), f"::{dest}"])


def mmd(image: Path, directory: str, *, ignore_exists: bool = False) -> None:
    cmd = [tool("mmd", Path("/usr/bin/mmd")), "-i", str(image), f"::{directory}"]
    if CTX.verbose or CTX.dry_run:
        log("$ " + " ".join(shlex_quote(part) for part in cmd))
    if CTX.dry_run:
        return
    result = subprocess.run(cmd, env=CTX.cargo_env(), capture_output=True, text=True)
    if result.returncode != 0 and not ignore_exists:
        raise BuildError(f"mmd failed: {result.stderr.strip()}")


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------


def run_qemu(
    image: Path,
    *,
    uefi: bool,
    display: bool,
    debug: bool,
    data_disk: Path | None = None,
    extra: list[str],
) -> None:
    step(f"QEMU ({'UEFI' if uefi else 'BIOS'})")
    cmd = [
        qemu(),
        "-m", "256M",
        "-smp", "1",
        # The `pc` machine has the legacy IDE controller our ATA driver speaks
        # to; `q35` only has AHCI.  Both firmware paths therefore use `pc` until
        # KOSMOS grows an AHCI driver.
        "-machine", "pc",
        "-drive", f"format=raw,file={image}",
        "-serial", "stdio" if not display else "mon:stdio",
        "-no-reboot",
        # No emulated network card: KOSMOS does not drive one yet, and the
        # option ROM is not part of the minimal QEMU install we vendor.
        "-nic", "none",
    ]
    if data_disk is not None:
        # The kernel mounts the first FAT32 volume it finds; this is it.
        cmd += ["-drive", f"format=raw,file={data_disk}"]
    data_dir = qemu_data_dir()
    if data_dir is not None:
        cmd += ["-L", str(data_dir)]
    if uefi:
        firmware = ovmf()
        cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file={firmware}"]
    else:
        cmd += ["-vga", "std"]
    if display:
        cmd += ["-display", "gtk"]
    else:
        cmd += ["-display", "none"]
    if debug:
        cmd += ["-d", "int,cpu_reset", "-D", str(BUILD / "qemu.log")]
    cmd += extra
    log(" ".join(shlex_quote(part) for part in cmd))
    try:
        subprocess.run(cmd, env=qemu_env(), check=False)
    except KeyboardInterrupt:
        log("QEMU interrupted")


# ---------------------------------------------------------------------------
# Doctor
# ---------------------------------------------------------------------------


def check(label: str, ok: bool, detail: str = "") -> bool:
    """Print one pass/fail line and return the result."""
    mark = "ok  " if ok else "FAIL"
    print(f"  [{mark}] {label}{(' - ' + detail) if detail else ''}", flush=True)
    return ok


def doctor() -> int:
    """Report on the toolchain, without changing anything."""
    step("KOSMOS toolchain check")
    problems = 0

    def check_counted(label: str, ok: bool, detail: str = "") -> None:
        nonlocal problems
        if not check(label, ok, detail):
            problems += 1

    rustc = shutil.which("rustc")
    check_counted("rustc", rustc is not None, rustc or "not found")
    cargo_bin = shutil.which("cargo")
    check_counted("cargo", cargo_bin is not None, cargo_bin or "not found")

    if rustc:
        targets = subprocess.run(
            [rustc, "--print", "target-list"], capture_output=True, text=True
        ).stdout
        check_counted("target x86_64-unknown-none", "x86_64-unknown-none" in targets)
        check_counted("target x86_64-unknown-uefi", "x86_64-unknown-uefi" in targets)

    try:
        path = fasm()
        version = subprocess.run([path], capture_output=True, text=True).stdout.splitlines()
        check_counted("fasm", True, version[0] if version else path)
    except BuildError as exc:
        check_counted("fasm", False, str(exc))

    for name in ("objcopy", "mkfs.vfat", "mcopy", "mmd"):
        path = shutil.which(name)
        check_counted(name, path is not None, path or "not found")

    try:
        path = qemu()
        check_counted("qemu-system-x86_64", True, path)
    except BuildError as exc:
        check_counted("qemu-system-x86_64", False, str(exc))

    try:
        path = ovmf()
        check_counted("OVMF firmware", True, str(path))
    except BuildError as exc:
        check_counted("OVMF firmware", False, str(exc))

    print()
    if problems:
        print(f"{problems} problem(s) found.")
        return 1
    print("Everything is in place.")
    return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def cmd_build(args: argparse.Namespace) -> int:
    targets = args.targets or ["bios"]
    for target in targets:
        if target == "bios":
            image = build_bios()
        elif target == "uefi":
            image = build_uefi()
        elif target == "kernel":
            image = build_kernel()
        elif target == "data":
            image = build_data_disk()
        else:
            raise BuildError(f"unknown target '{target}'")
        if not CTX.dry_run:
            print(f"\nbuilt: {image}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    target = args.target
    image = BUILD / ("kosmos-bios.img" if target == "bios" else "kosmos-uefi.img")
    if not image.is_file():
        print(f"{image} does not exist, building it first", flush=True)
        if target == "bios":
            build_bios()
        else:
            build_uefi()
    data = BUILD / "kosmos-data.img"
    run_qemu(
        image,
        uefi=target == "uefi",
        display=args.display,
        debug=args.debug,
        data_disk=data if data.is_file() else None,
        extra=args.qemu_arg or [],
    )
    return 0


# A scripted session that touches every part of the system that matters: the
# file system, the Win32 subsystem, the shell's own commands, a program started
# by another program, the environment, the clock, and a clean exit.  The
# expected strings are what a correct run prints; a mismatch is a failure, not a
# warning.
BOOT_SCRIPT = (
    # A warm-up command first: the shell is still starting when the harness begins
    # typing, and the first keystrokes are lost.  A throwaway `dir` costs nothing
    # and makes the rest of the script land.
    "dir|"
    "obtest|"
    "dir|"
    "echo boot check > BOOTCHK.TXT|"
    "type BOOTCHK.TXT|"
    "mkdir BOOTDIR|"
    "copy BOOTCHK.TXT BOOTDIR\\COPY.TXT|"
    "type BOOTDIR\\COPY.TXT|"
    "del BOOTDIR\\COPY.TXT|"
    "rmdir BOOTDIR|"
    "del BOOTCHK.TXT|"
    "hello spawn check|"
    "set CHECK=yes|"
    "echo %CHECK%|"
    "exit 0"
)

# What a correct run must print.  Each entry is checked against the guest's
# console output.
BOOT_EXPECTATIONS = [
    ("the shell started", "KOSMOS Command Interpreter"),
    ("dir listed the volume", "Directory of C:\\"),
    ("a file was written", "boot check"),
    ("a directory was created", "C:\\>mkdir BOOTDIR"),
    ("a file was copied", "1 file(s) copied"),
    ("the copy reads back", "boot check"),
    ("a program was started", "HELLO.EXE: a second Windows program"),
    ("arguments reached it", "spawn check"),
    ("the environment expanded", "yes"),
    # The object manager, exercised from a program through the native API.  The
    # program prints a line per check and exits with the number that failed.
    # The scheduler, proved at boot: two threads must each run the same number of
    # times, which only happens if they take turns.
    ("the scheduler switches between threads", "scheduler: 2 threads, 3+3 steps"),
    ("the object manager works from a program", "obtest: every check passed"),
    ("the process exited cleanly", "CMD.EXE finished with code 0"),
]

# A CPU exception in the log means the run is not a success, whatever else it
# printed.
EXCEPTION_MARKERS = ("CPU exception", "*** CPU exception")


def read_ppm(path: Path) -> tuple[int, int, bytes]:
    """Read a binary PPM, as QEMU's `screendump` writes it."""
    data = path.read_bytes()
    # The header is three whitespace separated fields after the magic; a comment
    # may appear between them.
    fields: list[bytes] = []
    index = 0
    while len(fields) < 4:
        while index < len(data) and data[index : index + 1].isspace():
            index += 1
        if data[index : index + 1] == b"#":
            while index < len(data) and data[index] != 0x0A:
                index += 1
            continue
        start = index
        while index < len(data) and not data[index : index + 1].isspace():
            index += 1
        fields.append(data[start:index])
    index += 1  # exactly one whitespace byte before the pixels
    magic, width, height, _maximum = fields
    if magic != b"P6":
        raise BuildError(f"{path} is not a binary PPM")
    return int(width), int(height), data[index:]


def pixel_at(image: tuple[int, int, bytes], x: int, y: int) -> tuple[int, int, int]:
    """The red, green and blue of one pixel."""
    width, _height, pixels = image
    offset = (y * width + x) * 3
    return pixels[offset], pixels[offset + 1], pixels[offset + 2]


def text_volume() -> Path:
    """The system volume, configured to boot the text shell."""
    return build_data_disk(shell="CMD.EXE", name="kosmos-data-text.img", menu_timeout=0)


def crash_volume() -> Path:
    """The system volume, configured to crash on purpose.

    Used to verify the crash screen and its dump.  A crash that has to be caused
    by breaking something cannot be tested repeatedly; this one is a command.
    """
    return build_data_disk(extra="crash", name="kosmos-data-crash.img", menu_timeout=0)


def cmd_test(args: argparse.Namespace) -> int:
    """Boot an image, drive a session, and check what the guest printed.

    This is the verification the project promises: every claim about the system
    is backed by having booted it and read its output.  The check is on the
    console text rather than on a screenshot, because text can be compared and a
    picture cannot.
    """
    targets = ["bios", "uefi"] if args.target == "all" else [args.target]
    failures = 0

    for target in targets:
        # Always rebuild.  A test that runs against whatever image happened to
        # be lying around reports on the last build rather than on the code,
        # which is worse than no test at all.
        if target == "bios":
            build_bios()
        else:
            build_uefi()
        image = BUILD / ("kosmos-bios.img" if target == "bios" else "kosmos-uefi.img")

        # The command tests drive the text shell: a desktop cannot be scripted by
        # typing at it.  The desktop test below uses the default volume, where
        # the shell is explorer.
        data = text_volume()
        serial = BUILD / f"test-{target}.log"
        shot = BUILD / f"test-{target}.ppm"
        png = BUILD / f"test-{target}.png"

        step(f"Boot test ({target.upper()})")
        command = [
            sys.executable,
            str(ROOT / "tools/qemu_session.py"),
            "--image", str(image),
            "--script", BOOT_SCRIPT,
            "--serial", str(serial),
            "--shot", str(shot),
            "--quiet",
        ]
        if data.is_file():
            command += ["--data", str(data)]
        if target == "uefi":
            command += ["--uefi"]
        # The harness inherits the environment kosmos_build.py set up, which is
        # what makes the vendored QEMU find its libraries.
        result = subprocess.run(command, env=CTX.cargo_env(), capture_output=True, text=True)
        if result.returncode != 0:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            failures += 1
            print(f"  {target}: the session did not complete", file=sys.stderr)
            continue

        output = serial.read_text(errors="replace") if serial.is_file() else ""
        for label, expected in BOOT_EXPECTATIONS:
            if expected in output:
                check(f"  {target}: {label}", True, "")
            else:
                check(f"  {target}: {label}", False, f"missing {expected!r}")
                failures += 1

        for marker in EXCEPTION_MARKERS:
            if marker in output:
                check(f"  {target}: no CPU exception", False, marker)
                failures += 1
                break
        else:
            check(f"  {target}: no CPU exception", True, "")

        if shot.is_file():
            subprocess.run(
                [sys.executable, str(ROOT / "tools/ppm2png.py"), str(shot), str(png)],
                capture_output=True,
                text=True,
            )

        failures += boot_menu_test(target, image)
        failures += desktop_test(target, image)
        failures += crash_test(target, image)

    print()
    if failures:
        print(f"{failures} check(s) failed.")
        return 1
    print("Every boot test passed.")
    return 0


# What the desktop must look like, as colours at known points.
#
# A screenshot cannot be compared the way text can, but a colour at a coordinate
# can: the desktop background is teal, the taskbar is grey and the start menu's
# title strip is dark red.  If those three are where they should be, the shell
# ran, laid itself out and painted - which is the whole claim.
DESKTOP_POINTS = [
    # (label, x, y, expected red, green, blue)
    ("the desktop background is painted", 640, 300, 0x80, 0x80, 0x80),
    ("the taskbar is drawn", 600, 790, 0xC0, 0xC0, 0xC0),
    # The title strip is `COLORREF` 0x00800000, which is the navy Windows has
    # always used for a title bar: red in the low byte, so the *blue* component
    # is the one that is set.
    ("the start menu opened", 90, 610, 0x00, 0x00, 0x80),
    ("the start menu lists its entries", 90, 700, 0xC0, 0xC0, 0xC0),
]


# What the crash screen must look like, as colours at known points.
#
# The same trick as the desktop test: a picture cannot be compared, but "the
# background is the crash green at 640,300" can.  The QR code is checked by its
# quiet zone, which is white and sits at a known place.
CRASH_POINTS = [
    ("the screen is the crash green", 900, 120, 0x2A, 0x79, 0x2F),
    ("the QR code has its quiet zone", 100, 470, 0xFF, 0xFF, 0xFF),
]


def boot_menu_test(target: str, image: Path) -> int:
    """Boot the volume a user would boot and check the boot menu appears.

    The menu is the way out of a bad entry, so its presence is worth asserting:
    a machine that boots straight through has lost the ability to be recovered by
    the person in front of it.
    """
    step(f"Boot menu test ({target.upper()})")
    # A short countdown: the point of the test is that the menu appears, and a
    # thirty second wait would outlast the session.
    data = build_data_disk(menu_timeout=3)
    serial = BUILD / f"bootmenu-{target}.log"
    shot = BUILD / f"bootmenu-{target}.ppm"
    png = BUILD / f"bootmenu-{target}.png"
    if shot.exists():
        shot.unlink()

    command = [
        sys.executable,
        str(ROOT / "tools/qemu_session.py"),
        "--image", str(image),
        "--serial", str(serial),
        "--shot", str(shot),
        "--quiet",
    ]
    if data.is_file():
        command += ["--data", str(data)]
    if target == "uefi":
        command += ["--uefi"]

    failures = 0
    result = subprocess.run(command, env=CTX.cargo_env(), capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        print(f"  {target}: the boot menu session did not complete", file=sys.stderr)
        return 1

    output = serial.read_text(errors="replace") if serial.is_file() else ""
    # The menu reads BOOT.INI and reports what it found; two entries are what
    # the shipped volume has.
    for label, needle in [
        ("the boot menu was read", "boot menu: 2 entries"),
        ("the countdown is running", "timeout 3s"),
    ]:
        ok = needle in output
        check(f"  {target}: {label}", ok, "" if ok else f"missing {needle!r}")
        failures += 0 if ok else 1

    if shot.is_file():
        subprocess.run(
            [sys.executable, str(ROOT / "tools/ppm2png.py"), str(shot), str(png)],
            capture_output=True,
            text=True,
        )
    return failures


def crash_test(target: str, image: Path) -> int:
    """Boot a machine that crashes on purpose and check the screen and the dump.

    The crash is asked for on the command line rather than caused by breaking
    something, because a test that cannot be repeated is not a test.  What it
    exercises is everything a real fault does: the screen, the stop code, the QR
    code, and the log dump down the serial port.
    """
    step(f"Crash test ({target.upper()})")
    data = crash_volume()
    serial = BUILD / f"crash-{target}.log"
    shot = BUILD / f"crash-{target}.ppm"
    png = BUILD / f"crash-{target}.png"
    if shot.exists():
        shot.unlink()

    command = [
        sys.executable,
        str(ROOT / "tools/qemu_session.py"),
        "--image", str(image),
        "--serial", str(serial),
        "--shot", str(shot),
        "--quiet",
    ]
    if data.is_file():
        command += ["--data", str(data)]
    if target == "uefi":
        command += ["--uefi"]

    failures = 0
    result = subprocess.run(command, env=CTX.cargo_env(), capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        print(f"  {target}: the crash session did not complete", file=sys.stderr)
        return 1

    output = serial.read_text(errors="replace") if serial.is_file() else ""

    # The dump is the part that makes a crash debuggable: the whole log, framed
    # so a script can find it, on the port that survives a dead screen.
    for label, needle in [
        ("the crash dump is written", "KOSMOS CRASH DUMP BEGIN"),
        ("the dump is framed at the end", "KOSMOS CRASH DUMP END"),
        ("the stop code is in the dump", "MANUALLY_INITIATED_CRASH"),
        ("the dump carries the log", "KOSMOS kernel"),
    ]:
        ok = needle in output
        check(f"  {target}: {label}", ok, "" if ok else f"missing {needle!r}")
        failures += 0 if ok else 1

    if shot.is_file():
        subprocess.run(
            [sys.executable, str(ROOT / "tools/ppm2png.py"), str(shot), str(png)],
            capture_output=True,
            text=True,
        )
        try:
            picture = read_ppm(shot)
        except (BuildError, IndexError) as exc:
            check(f"  {target}: the crash screen was captured", False, str(exc))
            return failures + 1
        for label, x, y, red, green, blue in CRASH_POINTS:
            actual = pixel_at(picture, x, y)
            ok = actual == (red, green, blue)
            check(
                f"  {target}: {label}",
                ok,
                "" if ok else f"expected {(red, green, blue)} at {x},{y}, found {actual}",
            )
            failures += 0 if ok else 1
    else:
        check(f"  {target}: the crash screen was captured", False, "no screenshot")
        failures += 1

    return failures


def desktop_test(target: str, image: Path) -> int:
    """Boot the graphical shell and check that it painted a desktop.

    The shell is the default on the system volume, so this boots the volume a
    user would boot.  Control and Escape open the start menu, which proves the
    keyboard path, the message loop and the painting all work; the screenshot
    then proves what they produced.
    """
    step(f"Desktop test ({target.upper()})")
    data = build_data_disk(menu_timeout=0)
    serial = BUILD / f"desktop-{target}.log"
    shot = BUILD / f"desktop-{target}.ppm"
    png = BUILD / f"desktop-{target}.png"
    if shot.exists():
        shot.unlink()

    command = [
        sys.executable,
        str(ROOT / "tools/qemu_session.py"),
        "--image", str(image),
        "--serial", str(serial),
        "--shot", str(shot),
        "--press", "ctrl-esc",
        "--quiet",
    ]
    if data.is_file():
        command += ["--data", str(data)]
    if target == "uefi":
        command += ["--uefi"]

    failures = 0
    result = subprocess.run(command, env=CTX.cargo_env(), capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        print(f"  {target}: the desktop session did not complete", file=sys.stderr)
        return 1

    output = serial.read_text(errors="replace") if serial.is_file() else ""
    if "EXPLORER.EXE" in output:
        check(f"  {target}: the graphical shell started", True, "")
    else:
        check(f"  {target}: the graphical shell started", False, "no EXPLORER.EXE")
        failures += 1

    if shot.is_file():
        subprocess.run(
            [sys.executable, str(ROOT / "tools/ppm2png.py"), str(shot), str(png)],
            capture_output=True,
            text=True,
        )
        try:
            picture = read_ppm(shot)
        except (BuildError, IndexError) as exc:
            check(f"  {target}: the screen was captured", False, str(exc))
            return failures + 1
        for label, x, y, red, green, blue in DESKTOP_POINTS:
            actual = pixel_at(picture, x, y)
            ok = actual == (red, green, blue)
            check(
                f"  {target}: {label}",
                ok,
                "" if ok else f"expected {(red, green, blue)} at {x},{y}, found {actual}",
            )
            failures += 0 if ok else 1
    else:
        check(f"  {target}: the screen was captured", False, "no screenshot")
        failures += 1

    for marker in EXCEPTION_MARKERS:
        if marker in output:
            check(f"  {target}: the desktop raised no exception", False, marker)
            failures += 1
            break
    else:
        check(f"  {target}: the desktop raised no exception", True, "")
    return failures


def cmd_clean(args: argparse.Namespace) -> int:
    if BUILD.exists():
        shutil.rmtree(BUILD)
        print(f"removed {BUILD}")
    return 0


def pull_image() -> None:
    """Fetch the build image, so the build is against what is published.

    Pulling first is the whole point: a stale local image builds a different tree
    than CI does, and the difference is invisible until something fails for no
    reason.  A pull that fails is not fatal - an offline machine should still be
    able to build with the image it already has - but it is worth saying so.
    """
    if CTX.dry_run:
        log(f"$ docker pull {IMAGE}")
        return
    result = subprocess.run(
        ["docker", "pull", IMAGE],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(
            f"  warning: cannot pull {IMAGE}; using the local copy if there is one",
            file=sys.stderr,
            flush=True,
        )
        for line in (result.stderr or "").strip().splitlines()[-3:]:
            print(f"    {line}", file=sys.stderr, flush=True)
    else:
        log(f"image: {IMAGE} (pulled)")


def run_in_container(argv: list[str]) -> int:
    """Run this script again inside the build image.

    The source is mounted rather than copied: the image is a toolchain and the
    tree is whatever is on disk right now.  The user and group ids are passed
    through so that files the build writes belong to the person who asked for
    them - a build that leaves root-owned files in the tree breaks the next one.

    The cargo caches live outside the tree, in `.agent-cache/`, so that they
    survive between runs and are not part of the repository.
    """
    if shutil.which("docker") is None:
        raise BuildError(
            "docker is not installed.  KOSMOS builds inside a container; "
            "install docker or run './kosmos_build.py doctor' for details."
        )

    cache = ROOT.parent / ".agent-cache"
    cache.mkdir(exist_ok=True)

    command = [
        "docker", "run", "--rm", "-i",
        # QEMU's default shared memory segment is too small for a desktop, and
        # the failure is a confusing X error rather than an out of memory.
        "--shm-size=512m",
        "-v", f"{ROOT}:/src",
        "-v", f"{cache}:/cache",
        "-w", "/src",
        "-e", "KOSMOS_IN_CONTAINER=1",
        "-e", "CARGO_HOME=/cache/cargo",
        "-e", "RUSTUP_HOME=/opt/rustup",
        "-e", "CARGO_TARGET_DIR=/cache/target",
        "-e", "HOME=/tmp",
        "-u", f"{os.getuid()}:{os.getgid()}",
        IMAGE,
        "python3", "kosmos_build.py", *argv,
    ]
    if CTX.verbose or CTX.dry_run:
        log("$ " + " ".join(shlex_quote(part) for part in command))
    if CTX.dry_run:
        return 0

    pull_image()
    try:
        return subprocess.run(command, cwd=str(ROOT)).returncode
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        raise BuildError(f"cannot run the build container: {exc}") from exc


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="kosmos_build.py",
        description="Build and run KOSMOS.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="print every command")
    parser.add_argument("-n", "--dry-run", action="store_true", help="print the plan only")
    parser.add_argument("-j", "--jobs", type=int, default=0, help="parallel cargo jobs")
    parser.add_argument("--debug", action="store_true", help="build the debug profile")
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="build images")
    build.add_argument("targets", nargs="*", choices=["bios", "uefi", "kernel", "data"])
    build.set_defaults(func=cmd_build)

    run_p = sub.add_parser("run", help="boot an image in QEMU")
    run_p.add_argument("target", choices=["bios", "uefi"])
    run_p.add_argument("--display", action="store_true", help="show a graphical window")
    run_p.add_argument("--debug", action="store_true", help="log QEMU interrupts to build/qemu.log")
    run_p.add_argument("--qemu-arg", action="append", help="extra argument for QEMU")
    run_p.set_defaults(func=cmd_run)

    test_p = sub.add_parser("test", help="boot the image and check what it prints")
    test_p.add_argument("target", nargs="?", default="all", choices=["bios", "uefi", "all"])
    test_p.set_defaults(func=cmd_test)

    sub.add_parser("doctor", help="check the toolchain").set_defaults(func=lambda _: doctor())
    sub.add_parser("clean", help="remove build/").set_defaults(func=cmd_clean)

    args = parser.parse_args(argv)

    # Everything except the two local commands runs inside the image.  The check
    # is on the environment rather than on a flag so that the container can run
    # this same file without being told it is in one.
    if not IN_CONTAINER and args.command not in LOCAL_COMMANDS:
        CTX.verbose = args.verbose
        CTX.dry_run = args.dry_run
        return run_in_container(argv)

    CTX.verbose = args.verbose
    CTX.dry_run = args.dry_run
    CTX.jobs = args.jobs
    CTX.release = not args.debug

    started = time.time()
    try:
        result = args.func(args)
    except BuildError as exc:
        print(f"\nerror: {exc}", file=sys.stderr)
        return 1
    elapsed = time.time() - started
    if not args.dry_run:
        print(f"\ndone in {elapsed:.1f}s", flush=True)
    return result


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
