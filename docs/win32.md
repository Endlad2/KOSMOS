# The Win32 subsystem

How a Windows program runs on KOSMOS, and why each piece is where it is.

## The problem

A Windows program is a PE32+ image.  It does not contain an operating system; it
contains code that expects one.  It is entered with the Windows x64 calling
convention, it allocates through `HeapAlloc`, it prints through
`WriteConsoleW`, and it calls all of those through a table of function pointers
that the loader fills in before the first instruction runs.

KOSMOS has to supply three things:

1. an address space with the image mapped into it,
2. an import address table whose entries are callable, and
3. implementations of the functions those entries point at.

The design question is what sits behind the import address table.  A real
Windows puts a user-mode DLL there.  KOSMOS could do the same, but a DLL is
another image to load, another address space to manage and another chance for a
program to corrupt something the system depends on.

## The answer: thunks

KOSMOS puts a *thunk* there, inside a real DLL on the volume.  One stub per
exported function, eight bytes each:

```
mov eax, <function id>
int 0x80
ret
```

The stub is the entire user-mode surface of the Win32 API.  It does one thing:
it enters the kernel.

The DLLs are generated rather than compiled: `tools/mkwin32dlls.py` reads the
export tables in `subsys/win32/src/modules.rs` and writes a PE32+ image whose
export directory points at the thunks.  That is why `KERNEL32.DLL` is two and a
half kilobytes - it contains the boundary and nothing else, because the
implementation is in the kernel and the semantics belong to the subsystem.

`kernel/src/dlls.rs` maps them at boot and answers import resolution from their
export directories.  A program binds to `KERNEL32.DLL` exactly as it would on
Windows, and the loader does not care that the code behind it is a system call.

The kernel's system call entry checks `rax` against the thunk base.  A value in
that range is a Win32 call, not a KOSMOS system call, and takes a different
path: `kernel/amd64/src/cpu/win64.rs` builds a proper Win64 call frame on the
*kernel* stack - 32 bytes of shadow space, the stack arguments copied across,
the register arguments loaded into `rcx`, `rdx`, `r8`, `r9` - and calls the
implementation.  The result goes back into `rax` and the stub returns.

### Why the kernel patches the ids

The thunk carries a function id, and the kernel owns the numbering.  Rather than
have the generator and the kernel agree on an order - a standing invitation to
dispatch a call to the wrong implementation - the loader looks each exported name
up in the call table and writes the real id into the thunk.  A DLL built from an
older export list then fails at load time with a missing name, which is a bug
report, rather than at run time with a crash, which is a mystery.

### Why the DLL a function lives in matters

`FillRect` and `DrawTextW` are in `user32`, not `gdi32`, because that is where
Windows puts them.  This was discovered the honest way: the linker refused to
bind them to the wrong DLL, because the program's import table named the right
one.  Matching the real layout is not pedantry - a program that imports from
`user32!DrawTextW` cannot run otherwise, and every real program does.

### Why not call the implementation directly from the stub

Because then the stub would need to know a kernel address, and a program that
can read its own import table could compute where the kernel lives.  Keeping
the table in the kernel and passing only an integer means the program cannot
learn anything it could not learn anyway.

### Why build the frame on the kernel stack

The alternative is to leave `rsp` on the user stack and `jmp` to the function.
That works, and it saves eight word copies, but it means kernel code runs on a
stack the program controls.  A program with a deliberately tiny stack would then
fault *inside the kernel*, at ring 0, with no way to tell the difference between
a bug in the program and a bug in the system.  Copying the arguments costs
nothing measurable and removes the whole class of problem.

## The pieces

| Where | What it is |
| --- | --- |
| `subsys/win32/src/types.rs` | the Windows ABI, spelled out: handles, `DWORD`, `WCHAR`, `WIN32_FIND_DATAW`, error codes |
| `subsys/win32/src/host.rs` | the `Host` trait: everything the subsystem needs from the kernel, and nothing more |
| `subsys/win32/src/module.rs` | the DLL registry and import resolution |
| `subsys/win32/src/modules.rs` | the export tables of the five DLLs |
| `subsys/win32/src/user32.rs` | windows, messages, the message loop, the pointer |
| `subsys/win32/src/gdi32.rs` | device contexts, fills, frames, text |
| `subsys/win32/src/kernel32.rs` | the Win32 base API |
| `subsys/win32/src/ntdll.rs` | the native API |
| `subsys/win32/src/msvcrt.rs` | the C runtime functions a compiled program references |
| `subsys/win32/src/heap.rs` | the process heap |
| `subsys/win32/src/unwind.rs` | the structured exception handling stubs |
| `kernel/src/win32.rs` | the `Host` implementation, on top of KOSMOS |
| `kernel/src/thunks.rs` | the call numbering |
| `kernel/src/dlls.rs` | mapping the DLLs and patching their thunks |
| `tools/mkwin32dlls.py` | generating the DLLs from the export tables |
| `kernel/src/pe_loader.rs` | mapping a PE image into user space |
| `kernel/amd64/src/cpu/win64.rs` | the Win64 call frame |
| `userspace/cmd` | the command interpreter |
| `userspace/explorer` | the graphical shell: desktop, taskbar, start menu |

The subsystem never touches a disk, a screen or a page table.  It asks the
kernel through `Host`.  That is what keeps the Windows semantics in one place,
independent of how KOSMOS stores files, and it is why the whole subsystem can be
tested on a host machine.

## Things that are not obvious

### `extern "win64"` is not decoration

Windows x64 passes arguments in `rcx`, `rdx`, `r8`, `r9`.  SysV passes them in
`rdi`, `rsi`, `rdx`, `rcx`.  A function declared with the wrong convention
compiles, links, and then reads its arguments out of the wrong registers.  Every
exported function in the subsystem is `extern "win64"`, and the call frame
builder is what makes that true at run time.

### `memcpy` and `memset` must not be published under those names

The compiler emits calls to `memcpy` and `memset` with the **SysV** convention
for its own bookkeeping.  The Win32 subsystem implements them with the
**Windows** convention for imported programs.  If the two share a linker symbol,
the compiler's own calls land in the Windows version and the arguments arrive in
the wrong registers - which looks like memory corruption several functions
later.  The implementations are therefore named `c_memcpy` and `c_memset`; the
export table maps the *name string* `"memcpy"` to `c_memcpy`, and the two never
share a symbol.

### The process heap is not the kernel heap

`HeapAlloc` has to return an address the *program* can write to.  The kernel
heap lives at a supervisor-only address, so handing out pointers from it faults
the moment the program touches its own allocation.  `kernel/src/win32.rs` maps
memory into the process for the heap to carve up; `subsys/win32/src/heap.rs` is
a first-fit free list with splitting and coalescing over it.

### A program is entered with a return address

The Windows convention says a function is called with a return address on the
stack, and the compiler relies on it: it aligns its own frame against `rsp + 8`
and emits `movdqa` for the aligned spills.  Entering with `rsp` exactly at the
top of the stack leaves it eight bytes off and the first aligned store faults.
The kernel maps a one-instruction exit trampoline and pushes its address, which
puts `rsp` where the convention says it belongs.

### The unwinder is present but does nothing

Rust emits exception tables for every function, so the mingw linker pulls in the
personality routine and the image imports `RtlLookupFunctionEntry`,
`RtlVirtualUnwind` and friends from `kernel32` whether or not it ever throws.
KOSMOS does not unwind.  The functions implement the *contract* - "this address
has no unwind data" - without the machinery, and `RaiseException` terminates the
process, which is what an unhandled exception does on Windows too.

## Adding a function

Two edits and a rebuild:

```rust
// subsys/win32/src/kernel32.rs
#[no_mangle]
pub extern "win64" fn Beep(frequency: DWORD, duration: DWORD) -> BOOL { ... }
```

```rust
// subsys/win32/src/modules.rs
export!("Beep", crate::kernel32::Beep),
```

The thunk table is built from the export tables at boot, so the new function
gets an identifier, a stub and a place in the import resolution without anything
else changing.  If the implementation needs something from the kernel, add it to
`Host` and implement it in `kernel/src/win32.rs` - and only there.
