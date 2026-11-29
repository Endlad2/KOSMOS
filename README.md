# KOSMOS

An operating system written from scratch in Rust, with a Windows compatible
personality.

KOSMOS is a clean room design: no legacy C code, no copied source, no
"works because it was always done that way".  It targets the same problem
ReactOS does - running real Win32 software - but with an architecture built for
reading, changing and porting rather than for backwards compatibility.

## Design

Everything is a crate.  There is no build system beyond Cargo plus one Python
driver, and no crate drags in a pile of C sources, generated scripts or
vendored blobs.  Code shared by two components is its own crate under `lib/`.

```
KOSMOS/
  lib/                        reusable crates, no binaries
    bootinfo/                 the boot protocol: the only loader <-> kernel contract
    kosmos-log/               logging with a pluggable sink
    kosmos-font/              console bitmap font
    kosmos-port-io/           x86 port I/O primitives
    kosmos-serial/            16550 UART driver
    kosmos-block/             the block device trait
    kosmos-ata/               ATA PIO driver
    kosmos-fat/               read-only FAT32
    kosmos-pe/                PE32/PE32+ images: parse, map, relocate, import
    kosmos-syscall/           the system call stubs user programs call
    kosmos-rtc/               the CMOS clock, and FAT date and time packing
  boot/bootloader/            boot loader: architecture dispatch + shared logic
    amd64/                    x86_64 platform crate
      bios/                   legacy BIOS: fasm stage 1/2 + Rust long mode loader
      uefi/                   UEFI: uefi-rs application
  kernel/                     kernel: architecture dispatch + portable core
    amd64/                    x86_64 platform crate (cpu, framebuffer console)
  subsys/win32/               the Win32 personality: kernel32, ntdll, msvcrt
  userspace/cmd/              the command interpreter, a real PE32+ program
  userspace/hello/            a second PE32+ program, to prove spawning works
  disk/                       the contents of the data volume
  tools/                      the QEMU session harness used by `test`
  kosmos_build.py             the build tool
```

### Platform crates

When a component has to be implemented per architecture, the component crate
contains one crate per platform - `amd64`, and later `aarch64` and friends.
Those platform crates all expose the same functions with the same signatures;
only the implementations differ.  The `lib.rs` of the component starts by
selecting the right one for the target, and everything after that line is
portable.

```rust
#[cfg(target_arch = "x86_64")]
pub use kosmos_kernel_amd64 as arch;
```

### Firmware

Both boot paths are first class:

* **BIOS**: `stage1.asm` (512 bytes) loads `stage2.asm` (32 KiB of fasm) plus a
  flat Rust stage 2.  The assembly half collects the E820 map, picks a VBE
  mode, finds the ACPI RSDP and enters long mode; the Rust half drives the ATA
  controller itself, loads the kernel and builds the boot information.
* **UEFI**: a normal `BOOTX64.EFI` built with `uefi-rs`, using the graphics
  output protocol for the framebuffer and `SimpleFileSystem` for the kernel
  image.

Both produce the same `kosmos_bootinfo::BootInfo`, so the kernel cannot tell
them apart.

## The boot screen

![the boot screen](docs/images/boot-screen.png)

The first thing a machine shows: the mark in the middle, five dots below it with
one lit and moving around the row.  It goes up as soon as there is a framebuffer,
before anything that could fail, so a machine which then stops shows the user
*where* rather than a blank screen.

The mark is `media/logo.bmp`, compiled into the kernel - it has to be, because
the screen appears before the disk is mounted.  `boot_splash=off` on the command
line skips it.

The drawing lives in `lib/kosmos-splash`, which knows nothing about a
framebuffer and is tested without one: six unit tests cover the centring, the
blanking, the dot that moves, and a logo file that fails to parse.

## The boot menu

![the boot menu](docs/images/boot-menu.png)

`kosload` reads `BOOT.INI` and offers the entries it finds, with a countdown and
a highlight the arrow keys move.  Any key stops the countdown; Enter boots the
highlighted entry.

A machine that boots straight into its only entry has no way out of a bad one, so
the menu is on by default.  An entry's switches are appended to the kernel command
line, which is what makes a second entry useful: the same system, started the
other way.

A zero `timeout` means "do not stop here".  That is what the test volumes set -
a menu is right for a user and wrong for a machine under test, and a menu that
shows for a moment anyway would eat the first keystrokes of whatever runs next.

## The crash screen

![the crash screen](docs/images/crash-screen.png)

When the kernel cannot continue it shows the same things a modern Windows crash
screen shows, because those are the things that actually help: a face, a sentence
saying the machine is restarting, how far diagnostics have got, a QR code, and the
stop code - the one piece of information a developer needs and a user will read
out over the phone.

The QR code leads to this project's own repository, and the address is printed
next to it for anyone who cannot scan.

Behind the screen, the whole log goes down the serial port between two markers:

```
===== KOSMOS CRASH DUMP BEGIN =====
stop code: MANUALLY_INITIATED_CRASH
--- log ---
...
===== KOSMOS CRASH DUMP END =====
```

In QEMU that is a file, so a crash is something you can read afterwards rather
than something you had to be watching.

`crash` on the kernel command line stops the machine on purpose, with the same
screen and the same dump a real fault produces - a crash that can only be caused
by breaking something is a crash that cannot be tested.

The screen itself lives in `lib/kosmos-bsod` and knows nothing about a
framebuffer; `tools/make_qr.py` regenerates the code from a URL.

## The desktop

`explorer.exe` is a PE32+ program like any other: it imports from `user32` and
`gdi32` and runs a message loop.  Nothing about it is privileged, and the same
binary would run on a system that had those DLLs.

```
\KOSMOS\SYSTEM32\EXPLORER.EXE    the shell
\KOSMOS\SYSTEM32\USER32.DLL      windows, messages, the pointer
\KOSMOS\SYSTEM32\GDI32.DLL       fills, frames, text
```

It draws the desktop background, the icons from
`\Documents and Settings\Administrator\Desktop`, a taskbar with a working clock
and a start menu.  Control and Escape opens the menu; the mouse drives it when
there is a mouse.

The window manager has no per-window backing store: a window paints into the
screen clipped to its own rectangle, and asks to be repainted when something
covering it goes away.  For a shell at this size that is the right trade - a
backing store costs a screen sized allocation per window and buys nothing until
there are overlapping windows being dragged.

## Building

```sh
./kosmos_build.py doctor        # check that docker can run the build image
./kosmos_build.py build bios    # -> build/kosmos-bios.img
./kosmos_build.py build uefi    # -> build/kosmos-uefi.img
./kosmos_build.py run bios      # boot it in QEMU
./kosmos_build.py run uefi      # ... over UEFI
./kosmos_build.py test all      # boot both, drive a session, check the output
```

The arguments are the ones they always were.  What changed is where they run.

### Everything builds in a container

A build image is the answer to "it works on my machine".  `Dockerfile` describes
a slim Debian with everything KOSMOS needs - Rust and its three targets, `fasm`,
`objcopy`, `mkfs.vfat`, `mtools`, mingw, QEMU and OVMF - and `kosmos_build.py`
runs itself inside it:

```
$ ./kosmos_build.py build bios
  image: ghcr.io/endlad2/kosmos-builder:latest (pulled)
==> Kernel
  ...
built: /src/build/kosmos-bios.img
```

Three things about how that works are deliberate:

* **The image is pulled first.**  A stale local image builds a different tree
  than CI does, and the difference is invisible until something fails for no
  reason.  A pull that fails is not fatal - an offline machine can still build
  with the copy it has - but it says so.

* **The source is mounted, not copied.**  The image is a toolchain.  A toolchain
  that contains a snapshot of the code it builds is a toolchain that lies about
  what it built.

* **The user and group ids are passed through**, so files the build writes belong
  to the person who asked for them.  A build that leaves root-owned files in the
  tree breaks the next one.

`doctor` and `clean` stay outside the container: one is how you find out whether
your machine can run one, and the other only deletes files.

The image is published by [`.github/workflows/docker.yml`](.github/workflows/docker.yml)
on a change to the `Dockerfile` and once a week, because a pinned base image and
moving Debian packages rot quietly.  To build it yourself:

```sh
docker build -t kosmos-builder:latest .
```

### The toolchain directory

Before there was an image, KOSMOS was developed on a machine with no root, and
its prerequisites lived in `.tools/` beside the source tree.  That directory is
still honoured - `kosmos_build.py` and `tools/qemu_session.py` look there first
and fall back to `PATH` - so a machine with the packages installed needs nothing
special.  It is not tracked: it is a build prerequisite, like a compiler, and
tracking it would put a gigabyte of downloaded binaries into a clean room
project.

### Verifying

`test` is the part that makes every claim above checkable.  It boots the image,
types a session on the emulated keyboard, reads what the guest printed on the
serial port, and compares it with what a correct run must print:

```
$ ./kosmos_build.py test all
==> Boot test (BIOS)
  [ok  ]   bios: the shell started
  [ok  ]   bios: dir listed the volume
  ...
  [ok  ]   bios: no CPU exception
==> Desktop test (BIOS)
  [ok  ]   bios: the graphical shell started
  [ok  ]   bios: the desktop background is painted
  [ok  ]   bios: the taskbar is drawn
  [ok  ]   bios: the start menu opened
  [ok  ]   bios: the start menu lists its entries
  [ok  ]   bios: the desktop raised no exception
==> Boot test (UEFI)
  ...
Every boot test passed.
```

The command tests compare text, because text can be compared.  The desktop test
compares colours at known coordinates, because a picture cannot be compared but
"the desktop background is teal at 640,300" can - and that single claim is backed
by the shell having started, laid itself out and painted.  Both screenshots are
written to `build/` for a human to look at.

`tools/qemu_session.py` is the harness: it boots an image, types on the emulated
keyboard, moves the pointer, presses key combinations and reads the serial log.
It is a normal program that can be pointed at any image and any script.

## The Windows personality

KOSMOS does not reimplement Windows; it presents the Win32 API to programs that
expect it.  The pieces are deliberately separate:

```
subsys/win32      the API: kernel32, user32, gdi32, ntdll, msvcrt
kernel/src/thunks the call numbering
kernel/src/dlls   the DLLs on disk, mapped and bound at boot
kernel/src/pe_loader   mapping a PE image into user space
userspace/cmd     cmd.exe itself, a PE32+ program with no C runtime
userspace/explorer the shell: desktop, taskbar, start menu
tools/mkwin32dlls.py   generating the DLLs from the export tables
```

The DLLs are real files on the volume - `C:\KOSMOS\SYSTEM32\KERNEL32.DLL` and
the rest - not symbols compiled into the kernel.  They are generated rather than
compiled, because their only content is the boundary: an eight byte thunk per
export that enters the kernel.  `KERNEL32.DLL` is two and a half kilobytes.

A program calls `kernel32!WriteConsoleW` the way it always has: through a
function pointer in its import address table.  What it finds there is a small
stub that enters the kernel with `int 0x80`; the kernel calls the real
implementation with the Windows calling convention and returns the result.  The
program never sees kernel code and the kernel never trusts the program's stack.

`cmd.exe` is built for `x86_64-pc-windows-gnu` and linked with no CRT startup,
no C runtime and no borrowed source.  It implements `CD`, `CLS`, `COPY`, `DATE`,
`DEL`, `DIR`, `ECHO`, `EXIT`, `HELP`, `MKDIR`, `MOVE`, `PAUSE`, `REM`, `REN`,
`RMDIR`, `SET`, `TIME`, `TYPE`, `UPTIME`, `VER` and `VOL`, plus `>` and `>>`
redirection, `%NAME%` and `%1` expansion, and a batch interpreter with `GOTO`,
labels, `IF EXIST`, `CALL`, `SHIFT` and `ECHO OFF`.  It runs `AUTOEXEC.BAT` at
startup and starts other programs through `CreateProcessW`.

## The agent

`agent.py` is a local model working through the port unattended.  It reads
[`AGENT-PLAN.md`](AGENT-PLAN.md), does one task at a time, and writes down what
happened in [`AGENT-logs.md`](AGENT-logs.md).  Progress is in
[`AGENT-STATE.json`](AGENT-STATE.json).

```sh
./agent.py --status     # what is done, what is next
./agent.py              # work until the goal is met
./agent.py --once       # one task
./agent.py --task 12    # a specific task
```

It is built around three facts about a small model, and every design choice
follows from them.

**Its context is finite, so the plan is a file.**  Two hundred tasks do not fit
in a prompt that also has to hold source code.  The agent reads the plan from
disk, sends the model only the task it is on, and writes state back.  Nothing
survives between runs except what was written down - which is also what makes a
week of unattended work auditable.

**It will claim success, so the machine decides.**  A change is believed only
when `./kosmos_build.py test all` passes: the images build, both firmware paths
boot, and the boot checks compare what the guest printed and what it drew.  A
claim of "DONE" that does not survive that is treated as a failed attempt.

**It can delete working code faster than it can write new code.**  The first real
run replaced a fifteen hundred line build script with a five line note about it,
because the model answered in the wrong language and nothing checked.  So now:
a file must be read before it can be written, a write that shrinks a long file to
a fifth of its size is refused outright, the previous contents are kept, and a
write that breaks the build is reverted.  Three attempts, then the task is marked
blocked and the agent moves on, so one impossible task does not stall the rest.

The rule the plan is built on: **no stubs**.  A function that returns a fake
success is worse than one that does not exist, because it makes the next ten
tasks lie.  If a task cannot be done because something underneath is missing,
the thing underneath is the task.

## Status

Working today:

* BIOS boot from a raw disk image, ATA PIO loading, E820 and VBE
* UEFI boot from a FAT32 ESP, GOP framebuffer, ACPI discovery
* 64 bit kernel with its own GDT/TSS, IDT with exception reporting, PIC, PIT
* Serial console and a linear framebuffer text console sharing one log sink
* Physical memory map handover
* Physical and virtual memory management, a kernel heap, per-process address
  spaces with a user/supervisor split
* Ring 3 with system calls, a kernel stack per thread, and an exit path
* FAT32 with long file names: reading, and creating, replacing, appending to and
  deleting files and directories, mounted per volume with drive letters
* A PE32+ loader: sections, base relocations, import binding
* A Win32 subsystem and `cmd.exe` running in ring 3 on both BIOS and UEFI
* Programs starting other programs, with arguments and exit codes
* An environment: `%NAME%` expansion, batch arguments and `SET`
* File timestamps from the CMOS clock, shown by `DIR` and readable through
  `GetSystemTime`
* A system volume laid out the way a Windows installation is, with `\KOSMOS` as
  the system root and real DLLs in `\KOSMOS\SYSTEM32`
* A PS/2 mouse, a software cursor, and a graphical shell with a desktop,
  a taskbar with a live clock, and a start menu
* Window classes, a message loop, device contexts and clipped drawing
* An object manager: reference counted objects, a handle table with generations,
  and dispatcher objects that can be waited on
* Kernel threads with a priority scheduler, round-robin within a priority, and a
  context switch
* User threads: a program can start one, it runs in ring 3, and its handle is a
  waitable object like any other
* Mutants and semaphores, and waiting on several objects at once

Not yet:

* Preemptive scheduling of user programs; kernel threads switch, programs still
  run to completion
* Per-thread address spaces: every thread shares one page table today
* The native API beyond the handful of functions `kernel32` needs
* Pipes, `NUL`, and input redirection
* Overlapping windows: there is one window per shell and no z-order dragging
* Keyboard layouts other than a US scancode set 1 map

See `docs/` for the architecture notes.

## Licence

Apache License 2.0.  See `LICENSE` and `NOTICE`.
