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

## CRT and resource milestone

The AMD64 interrupt path now preserves x87/SSE state. Win64 exports carrying
scalar doubles translate XMM arguments and results explicitly because the KOSMOS
Rust kernel is built with a soft-float ABI. The CRT's wide command-line and
initial-environment imports bind to per-image data pages, not callable thunks.
The initial environment is an empty, terminated array. The executable loader
releases those pages (and the image) on exit.

KOSMOS also resolves module handles, looks up named exports from already mapped
system DLLs and reads RT_STRING resources from mapped EXEs. Arbitrary dynamic
DLLs (and their initialization) and ordinal exports are not implemented.

To generate the terminal smoke test (requires GNU as and objcopy):

```sh
python3 tools/build-crt-smoke.py /tmp/crttest.exe
python3 kosmos_build.py build uefi
python3 - <<'PY'
from pathlib import Path
import kosmos_build as b
b.build_dlls()
image = b.build_data_disk(shell="CRTTEST.EXE", name="crt-smoke.img",
                          extra="nomenu loglevel=debug", menu_timeout=0)
b.mcopy(image, Path("/tmp/crttest.exe"), "KOSMOS/SYSTEM32/CRTTEST.EXE")
PY
```

Boot `build/kosmos-uefi.img` via OVMF with `build/crt-smoke.img` as the second
IDE disk and capture serial output. Expected: `CRT FP + data imports + resources OK`
and `CRTTEST.EXE finished with code 0`. The PE verifies pow, sqrt, modf,
preservation of XMM6, both data imports, a dynamic symbol lookup, and both
pointer and copy modes of LoadStringW.

## Booting the original Calculator

No ReactOS executable or system DLL is included in this repository. For the
tested fixture, extract `reactos/system32/calc.exe` from the official AMD64
[ReactOS 0.4.17-dev-1438-g58fadb2 live CD](https://iso.reactos.org/livecd/reactos-livecd-0.4.17-dev-1438-g58fadb2-x64-msvc-win-dbg.7z).
The EXE SHA-256 is `a929c8ec2f8f0ea049b5e3f25a49eb7954a0af64beb4ea5b2a15183d183ec104`.

With the normal KOSMOS build dependencies available, run:

```sh
cargo run -p kosmos-win32 --example check_pe -- /path/to/calc.exe 102
KOSMOS_IN_CONTAINER=1 python3 kosmos_build.py build uefi
python3 tools/stage-reactos-calc.py /path/to/calc.exe
qemu-system-x86_64 -m 256 -bios /path/to/OVMF_CODE.fd -serial stdio -net none \
  -drive format=raw,file=build/kosmos-uefi.img,snapshot=on \
  -drive format=raw,file=build/reactos-calc-data.img,snapshot=on
```

The check reports **140 static import entries, 0 missing** for the verified
fixture. The UEFI test saw 487 relocations applied and the original standard
Calculator dialog opened. Both physical-style PS/2 mouse clicks on the controls
and QEMU key events for `7 * 8 =` displayed **56.**. The close button returned
exit status 0. A separate PE launcher called `CreateProcessW` twice on the same
image; each Calculator window accepted its close action and returned to the
launcher without a reboot.

This is not a full Windows implementation. The supported Win32 paths are those
needed by the standard Calculator. Arbitrary external DLL loading, arbitrary
keyboard layouts, modern themes/help integrations, the full Windows SEH model,
and all alternative calculator modes are not claimed as tested.
