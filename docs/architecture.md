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

boot/bootloader/   the loader: dispatch + firmware independent logic
  amd64/
    bios/          fasm stage 1 and 2, Rust long mode loader
    uefi/          uefi-rs application

kernel/            the kernel: dispatch + portable core
  amd64/           descriptor tables, interrupts, framebuffer console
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

Cargo settings that apply to every crate live in `.cargo/config.toml`.  Settings
that belong to one crate (linker scripts, for example) are emitted by that
crate's `build.rs`, so they travel with the crate.
