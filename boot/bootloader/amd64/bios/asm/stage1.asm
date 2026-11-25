; ===========================================================================
;  KOSMOS - BIOS stage 1 (boot sector)
;
;  The firmware loads the first 512 bytes of the disk at 0000:7C00 and jumps
;  to it in 16 bit real mode.  All we do here is load stage 2 (which lives at
;  LBA 1 and is 32 KiB of fasm code followed by the flat Rust stage2 image)
;  and jump to it.
;
;  The build tool patches a 16 byte header at file offset 0x1E0:
;      +0x00 u32 kernel_lba       first sector of the flat kernel image
;      +0x04 u32 kernel_sectors   size of the kernel image in sectors
;      +0x08 u32 stage2_sectors   sectors to load (stage2 + Rust part)
;      +0x0C u32 kernel_size      exact size of the kernel image in bytes
;
;  See stage2.asm for the full hand-off block layout.
;
;  This file is assembled with fasm, see kosmos_build.py.
; ===========================================================================

format binary as 'bin'
use16
org 0x7C00

HEADER_OFS   = 0x1E0        ; header offset inside the boot sector
STAGE2_SEG   = 0x0800       ; 0x8000, where stage 2 is loaded
HANDOFF      = 0x4F00       ; stage1 -> stage2 hand-off block

start:
        cli
        xor     ax, ax
        mov     ds, ax
        mov     es, ax
        mov     ss, ax
        mov     sp, 0x7C00
        sti
        cld

        mov     [boot_drive], dl

        ; --- copy the build header into the hand-off block ----------------
        mov     si, 0x7C00 + HEADER_OFS
        mov     di, HANDOFF
        mov     cx, 8                   ; 8 words = 16 bytes
        rep     movsw
        movzx   eax, byte [boot_drive]
        mov     [HANDOFF + 0x40], eax   ; boot drive for stage 2

        ; --- load stage 2 -------------------------------------------------
        mov     eax, [HANDOFF + 0x08]
        test    eax, eax
        jz      .fail
        mov     [remaining], eax
        mov     dword [lba], 1
        mov     word [dest_seg], STAGE2_SEG

.read_loop:
        mov     eax, [remaining]
        test    eax, eax
        jz      .loaded
        cmp     eax, 64                 ; at most 64 sectors (32 KiB) per call
        jbe     .have_chunk
        mov     eax, 64
.have_chunk:
        mov     [chunk], ax
        mov     [dap_count], ax
        mov     ax, [dest_seg]
        mov     [dap_seg], ax
        mov     word [dap_off], 0
        mov     eax, [lba]
        mov     [dap_lba], eax
        mov     dword [dap_lba + 4], 0

        mov     si, dap
        mov     dl, [boot_drive]
        mov     ah, 0x42
        int     0x13
        jc      .fail

        movzx   eax, word [chunk]
        add     [lba], eax
        sub     [remaining], eax
        shl     eax, 5                  ; sectors -> paragraphs
        add     [dest_seg], ax
        jmp     .read_loop

.loaded:
        mov     dl, [boot_drive]
        jmp     0x0000:0x8000

.fail:
        mov     al, 'E'
        mov     ah, 0x0E
        int     0x10
        cli
        hlt
        jmp     .fail

; ---------------------------------------------------------------------------
boot_drive:     db 0
remaining:      dd 0
lba:            dd 0
chunk:          dw 0
dest_seg:       dw 0

align 4
dap:
        db 16, 0
dap_count:      dw 0
dap_off:        dw 0
dap_seg:        dw 0
dap_lba:        dq 0

; ---------------------------------------------------------------------------
; Build header, patched in place by kosmos_build.py.
; ---------------------------------------------------------------------------
        times HEADER_OFS - ($ - $$) db 0
header:
        dd 0                            ; kernel_lba
        dd 0                            ; kernel_sectors
        dd 0                            ; stage2_sectors
        dd 0                            ; reserved

        times 510 - ($ - $$) db 0
        dw 0xAA55
