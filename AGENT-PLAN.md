# The plan

This is the work, in the order it has to be done.  It is a file rather than a
prompt because it is long, because it changes, and because a person has to be able
to read it and disagree with it.

`agent.py` reads this file, does one task at a time, and writes down what happened
in `AGENT-logs.md`.  A task is finished when the machine says so - the build
passes and the boot test proves the behaviour - not when the model says so.

## How to read a task

Each task is a heading with a number, then three or four lines:

- **Why**: what breaks without it, and what needs it afterwards.
- **Files**: where the work goes.  A hint, not a limit.
- **Done when**: what has to be true, in words.
- **Check**: optionally, the command that proves it, run through
  `kosmos_build.py`.  Without one, the agent falls back to the whole boot suite -
  which proves the tree still works but says nothing about whether *this* task
  was done.  A task that gains a test should gain a `Check:` line in the same
  change, so that the next run can tell the difference between "it was done" and
  "it was claimed".

Tasks are ordered by dependency.  A task that turns out to be impossible because
something underneath is missing means the thing underneath is the task: write it,
then come back.  That is not a detour, it is the plan being wrong about the order
and being corrected.

## The rule that shapes all of it

**No stubs.**  A function that returns a fake success is worse than a function
that does not exist, because the first one makes the next ten tasks lie.  If a
program needs `NtCreateFile` and there is no file system, then the file system is
the task.

## The goal

Supermium launches and loads a web page.  That is the last task, not the first:
nothing above it can be skipped, because a browser needs a window manager, a
thread scheduler, a heap, sockets, a TLS stack, a file system and a hundred
system calls.  When the system can run its own applications, the browser is a test
of the whole thing rather than a target on its own.

---

## Phase 1: the foundation the rest stands on

### 1. The build runs in the container

- Why: every task after this one is verified by building.  If the build only works on one machine, the agent cannot work anywhere.
- Files: `Dockerfile`, `.github/workflows/docker.yml`, `kosmos_build.py`
- Done when: `./kosmos_build.py build bios` succeeds inside the image, on a machine with no Rust installed.
- Check: test all

### 2. The DLL loader is complete

- Why: every ported program needs its imports resolved.  Forwarded exports, ordinal imports, delay loading and bound imports are all in real Windows binaries and none of them are handled.
- Files: `KOSMOS/kernel/src/pe_loader.rs`, `KOSMOS/lib/kosmos-pe/`
- Done when: a test image whose DLL forwards an export to another DLL loads and runs.

### 3. The native API surface is complete

- Why: a program calls dozens of `Nt*` functions before `main`.  The forty-six that exist are the ones a console program happens to use.
- Files: `KOSMOS/subsys/win32/src/ntdll.rs`
- Done when: the exports of the reference `ntdll.spec` that are not marked stub are all present, and a program that calls them in sequence runs.

## Phase 2: the kernel objects

### 4. Sections and shared memory

- Why: DLLs are mapped as sections, and every browser uses shared memory between its processes.
- Files: `KOSMOS/kernel/src/objects.rs`, `KOSMOS/lib/kosmos-ob/`
- Done when: two processes map the same section and see each other's writes.

### 5. Processes with their own address space

- Why: today there is one address space and one program.  Isolation is the point of an operating system, and a browser is many processes.
- Files: `KOSMOS/kernel/src/process.rs`, `KOSMOS/kernel/src/memory/paging.rs`
- Done when: a program starts another, both run, and neither can read the other's memory.

### 6. Preemptive user threads

- Why: a program that never yields currently owns the machine.  A browser has threads that compute.
- Files: `KOSMOS/kernel/src/thread.rs`, `KOSMOS/kernel/amd64/src/cpu/thread.rs`
- Done when: two user threads that never yield both make progress, proven by a boot test.

### 7. Kernel objects as waitable handles

- Why: `WaitForMultipleObjects` on a thread, a process and an event together is how a browser's message loop works.
- Files: `KOSMOS/kernel/src/objects.rs`
- Done when: a program waits on a mixed set and wakes on the right one.

## Phase 3: the file system

### 8. A writable file system with long names

- Why: FAT32 with 8.3 names cannot hold a browser's profile, and Windows programs expect `CreateFileW` with real paths.
- Files: `KOSMOS/lib/kosmos-fat/`, `KOSMOS/kernel/src/fs/`
- Done when: a program creates a file with a 100 character name, writes to it, and reads it back after a reboot.

### 9. The object manager's namespace

- Why: `\Device\...`, `\??\C:` and named objects are how programs find things.  Symbolic links and the object directory are the missing half of the object manager.
- Files: `KOSMOS/kernel/src/objects.rs`
- Done when: `\??\C:` resolves to the volume, and a program opens a named event from another process.

### 10. The registry

- Why: Windows programs read their settings from it, and a browser reads hundreds of keys before it draws a window.
- Files: `KOSMOS/kernel/src/registry.rs` (new)
- Done when: a program creates a key, writes a value, and reads it back in a later run.

## Phase 4: the graphics

### 11. The window manager is complete

- Why: the desktop draws windows but does not clip them, does not track focus properly, and has no z-order.  A browser's window is a complex child hierarchy.
- Files: `KOSMOS/subsys/win32/src/user32.rs`, `KOSMOS/kernel/src/win32.rs`
- Done when: two overlapping windows repaint correctly when one is dragged over the other.

### 12. Text rendering with real fonts

- Why: the console font is a 5x7 bitmap.  A browser renders proportional text at many sizes.
- Files: `KOSMOS/lib/kosmos-screen/src/text.rs`, `KOSMOS/subsys/win32/src/gdi32.rs`
- Done when: a program draws a string in two different fonts and sizes, and the result is legible in a screenshot.

### 13. Device contexts and drawing primitives

- Why: `BitBlt`, `StretchBlt`, `CreateCompatibleBitmap` and clipping regions are what every program draws with.
- Files: `KOSMOS/subsys/win32/src/gdi32.rs`
- Done when: a program draws an image, stretches it, and copies it between two windows.

## Phase 5: the system

### 14. Users, tokens and security descriptors

- Why: `logonui` and per-user rights need them, and a browser refuses to run as an unidentified user.
- Files: `KOSMOS/kernel/src/security.rs` (new)
- Done when: two users log in, see different desktops, and cannot read each other's files.

### 15. Services

- Why: Windows starts half of itself as services.  A browser's updater is one.
- Files: `KOSMOS/kernel/src/services.rs` (new)
- Done when: a service is registered, starts at boot, and can be stopped and started.

### 16. The logon screen and user switching

- Why: the last piece of a usable system, and the one that proves the security model works.
- Files: `KOSMOS/userspace/logonui/` (new)
- Done when: the machine boots to a login screen, accepts a password, and switching users keeps both sessions alive.

## Phase 6: the applications

### 17. The applications from the reference tree run

- Why: a browser is not the first program that has to work.  Calculators and paint programs exercise the same APIs with far less of them.
- Files: `KOSMOS/userspace/`
- Done when: `calc`, `notepad`, `mspaint` and `taskmgr` each start, draw, respond to a click, and exit, each with a screenshot.

### 18. Networking

- Why: a browser without a network is a picture of a browser.  A TCP/IP stack is the largest single piece left.
- Files: `KOSMOS/kernel/src/net/` (new)
- Done when: a program resolves a name over DNS and fetches a page over HTTP, and the bytes match what a host machine gets.

### 19. TLS

- Why: every page a browser loads is HTTPS.
- Files: `KOSMOS/subsys/win32/src/crypt32.rs` (new)
- Done when: a program completes a TLS handshake with a real server and prints the certificate's subject.

### 20. Supermium launches and loads a page

- Why: the goal.  Everything above exists to make this possible, and this proves all of it at once.
- Files: `KOSMOS/userspace/supermium/`, `kosmos_build.py`
- Done when: `./kosmos_build.py test supermium` boots the machine, starts the browser, loads `https://example.com`, and a screenshot shows the page rendered.
