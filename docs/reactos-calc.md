# ReactOS Calc compatibility target

The fixture is the unmodified `reactos/system32/calc.exe` from the official
[ReactOS AMD64 Live CD, revision 58fadb2](https://iso.reactos.org/livecd/reactos-livecd-0.4.17-dev-1438-g58fadb2-x64-msvc-win-dbg.7z).
The executable is **not** vendored. Its SHA-256 is
`a929c8ec2f8f0ea049b5e3f25a49eb7954a0af64beb4ea5b2a15183d183ec104`.

Run the compatibility preflight on a host (the final argument is the numeric
ID of the standard Calculator dialog):

```sh
cargo run -p kosmos-win32 --example check_pe -- /path/to/calc.exe 102
```

Exit 0 means every static import has a matching entry in the export table,
**not** that the executable runs. Exit 1 means missing imports; exit 2 means
an invalid input or unreadable requested resource. The tool does not run the
EXE or load any DLLs. The kernel also enumerates unresolved imports before
mapping the EXE.

At the first baseline this binary requests 140 static imports, of which
113 are missing. Its standard dialog has 30 controls. The KOSMOS PE reader can
read the resource and enumerate its controls, but that is not yet a running
USER32 dialog.

## Remaining work

1. Implement imported CRT data (e.g. `_wcmdln`, `__winitenv`) separately from
   function thunks, plus the required startup and floating-point call support.
2. Implement the necessary loader, registry/default-settings, GDI, and menu
   APIs. A resolved symbol must have the right ABI and behavior; a fake
   success-returning stub is not evidence of compatibility.
3. Build the runtime dialog on the parsed template and deliver input,
   focus, text updates, and button commands. Dispatch application callbacks
   through the user-mode boundary.
4. Verify the unchanged EXE in QEMU from `cmd.exe`: an interactive window,
   mouse and keyboard both producing 56 for 7 × 8, clean close and relaunch.
