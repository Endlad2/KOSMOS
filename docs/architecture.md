# KOSMOS architecture

This document explains the shape of the tree and the rules that keep it that
way.  It is meant to be read before changing anything structural.

## The one rule

**Everything is a crate, and a crate is self contained.**

A crate in this repository can be copied into another project and it builds:
it does not reach into a neighbouring directory, it does not run a code
generator, and it does not need a file that lives outside its own folder.

Two consequences follow, and they explain almost every layout decision below:

1. Code that two components need becomes its own crate in `lib/`.
2. A component that must differ per architecture contains one crate per
   architecture, and nothing else.

## Layers

```
lib/            reusable crates: no binaries, no hardware assumptions
  bootinfo      the boot protocol (plain data, shared by loaders and kernel)
  kosmos-log    logging with a pluggable sink
  kosmos-block  the block device trait
  kosmos-ata    ATA PIO driver, implements kosmos-block
  kosmos-fat    FAT32 reader, consumes kosmos-block
  kosmos-port-io x86 port I/O primitives
  kosmos-serial 16550 UART
  kosmos-font   console bitmap font
  kosmos-rtc    CMOS real time clock
  kosmos-pe     PE32+ reader and image mapper
  kosmos-bmp    uncompressed bitmap reader
  kosmos-screen the drawing surface the full screen views share
  kosmos-splash the boot screen
  kosmos-bsod   the crash screen

boot/bootloader/   the loader: dispatch + firmware independent logic
  amd64/
    bios/          fasm stage 1 and 2, Rust long mode loader
    uefi/          uefi-rs application

kernel/            the kernel: dispatch + portable core
  amd64/           descriptor tables, interrupts, framebuffer console, mouse
subsys/win32/      the Win32 API, in terms of a Host trait
userspace/         PE32+ programs: cmd, hello, explorer
disk/              the files that are copied onto the system volume
```

`lib/` is not "the library layer" in the sense of a monolithic libc; it is a
shelf of small crates with narrow interfaces.  `kosmos-fat` knows nothing about
ATA: it only sees `kosmos_block::BlockDevice`.  That is why the same FAT driver
would work on a USB stick, a ramdisk, or a network block device without a line
changing.

## Platform crates

When a component must be implemented per architecture, it looks like this:

```
boot/bootloader/          <- dispatcher, all shared logic
  amd64/                  <- x86_64 implementation
  aarch64/                <- would be next
```

Every platform crate exposes the same items with the same names, the same
signatures and the same semantics.  The dispatcher picks one in its first lines:

```rust
#[cfg(target_arch = "x86_64")]
pub use kosmos_bootloader_amd64 as arch;
```

Everything below that line is portable.  Adding an architecture means adding a
crate that satisfies the interface, not touching the shared code.

## The system volume

The drive has the shape a Windows installation has, with `\KOSMOS` in place of
`\ReactOS`:

```
\KOSMOS\SYSTEM32          the system DLLs and programs
\KOSMOS\SYSTEM32\CONFIG   the registry hives
\KOSMOS\SYSTEM32\DRIVERS  kernel drivers
\KOSMOS\INF, FONTS, ...   the rest of the system root
\Documents and Settings   user profiles
\Program Files            installed applications
\BOOT.INI \CONFIG.SYS ... the files a Windows installation leaves at the root
```

`kosmos_build.py` builds it from two places: `disk/` for the files authored by
hand, and the build output for the DLLs and programs.  The list of directories
lives in `SYSTEM_DIRECTORIES`, so adding one is a one line change.

## The Win32 boundary

The API is implemented in `subsys/win32`, against a `Host` trait that the kernel
implements once at boot.  That keeps the subsystem free of any knowledge of how
KOSMOS stores files or draws pixels, and makes it testable against a mock.

A program does not link against the subsystem directly.  It imports from DLLs on
the volume - `KERNEL32.DLL`, `USER32.DLL` and the rest - which
`tools/mkwin32dlls.py` generates from the subsystem's export tables.  Each export
is an eight byte thunk that enters the kernel through `int 0x80`, so the image
contains the boundary and nothing else.

The kernel still owns the numbering: `kernel/src/dlls.rs` maps the DLLs at boot
and patches each thunk with the id it finds in the call table.  A DLL built from
an older export list then fails at load time with a missing name rather than
dispatching a call to the wrong implementation.

## The boot protocol

`lib/bootinfo` is the only contract between the loaders and the kernel.  It is
plain old data: no function pointers, no traits, no allocation.  Both loaders
fill in a `BootInfo` and jump to the kernel entry point with a pointer to it.

Because the UEFI loader is compiled for `x86_64-unknown-uefi`, where `extern "C"`
means the Windows x64 calling convention, the entry point is declared
`extern "sysv64"` on both sides.  That is the one place where the ABI is spelled
out rather than assumed.

## Memory

The kernel runs on a flat identity map: virtual address `X` is physical address
`X`.  The loaders build that map with 2 MiB pages for the first 4 GiB, and the
kernel keeps using it.  Three layers sit on top:

* `memory::frames` - bitmap allocator for 4 KiB physical frames,
* `memory::paging` - the page tables; can map and unmap single pages,
* `memory::heap` - a first fit allocator for kernel objects, backed by frames
  that are mapped on demand, which is what makes `alloc`'s collections usable
  inside the kernel.

The heap lives at `0x1_0000_0000`, right above the identity mapped region, so it
never collides with physical memory.

## User space

User space lives at `0x0000_0080_0000_0000`, in PML4 slot 1.  That is not an
arbitrary choice: the first 4 GiB are identity mapped with 2 MiB pages, and a
huge page cannot carry the user bit for only part of its range.  Putting user
space outside the identity map means the kernel's own mapping is untouched and
the user/supervisor split is decided by one page table entry instead of by
carving holes in a huge page.

Three regions sit in slot 1, and they do not overlap:

| Range | What |
| --- | --- |
| `0x8000_0000_0000` + 2 MiB per image | loaded PE images |
| `0x8000_0800_0000` upward | the Win32 process heap |
| `0x8010_0000_0000` | the thunk page |
| `0x807f_ff00_0000` | the user stack, growing down |

Every level of the page table along the path to a user address carries the user
bit.  `paging::mark_user_path` sets them, and `paging::split_huge_page` breaks a
2 MiB page into 4 KiB pages when a mapping falls inside one - which is what
allows the heap to grow page by page inside a region the identity map already
covers.

## The build tool

`kosmos_build.py` is the entry point for everything that produces an artifact:

```
./kosmos_build.py doctor
./kosmos_build.py build bios
./kosmos_build.py run uefi --display
```

It is a normal Python program, not a shell script with delusions.  Each step is
a named function, `--dry-run` prints the plan, `--verbose` prints every command,
and the output always lands in `build/`, which can be deleted at any time.

## Verifying

Nothing in this project is claimed on the strength of having compiled.  A change
is finished when `./kosmos_build.py test all` passes, which means the image was
booted on both firmware paths and the guest printed what it was supposed to.

The harness is `tools/qemu_session.py`, and it is tracked rather than being
scratch: a verification tool that lives in a directory the build deletes is a
verification tool that will be lost.  It uses two independent channels - the
serial port for the guest's text, and the QEMU monitor for key presses and
screenshots - so a failure is reported as the exact line that was missing rather
than as "it looked wrong".

The checks are deliberately end to end.  `test` does not ask the kernel whether
it mounted a volume; it types `dir` and looks for the listing.

Cargo settings that apply to every crate live in `.cargo/config.toml`.  Settings
that belong to one crate (linker scripts, for example) are emitted by that
crate's `build.rs`, so they travel with the crate.
