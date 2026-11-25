; ===========================================================================
;  KOSMOS - BIOS stage 2
;
;  Entered in 16 bit real mode by stage 1 at 0000:8000 with the hand-off
;  block at HANDOFF.  Responsibilities, in order:
;
;    1. enable A20
;    2. collect the INT 15h/E820 memory map into E820_BUF
;    3. try to set a linear VBE mode and save the mode info block
;    4. find the ACPI RSDP
;    5. switch to 32 bit protected mode, build identity page tables for the
;       first 4 GiB, enter long mode
;    6. jump to the Rust stage 2 which lives right after this file at
;       0x10000
;
;  Reading the kernel image off the disk is done by the Rust stage 2 with its
;  own ATA driver: the BIOS `INT 13h` transfer buffer is limited to the first
;  megabyte of memory, and the kernel is linked at 2 MiB.
;
;  This file is exactly 32 KiB, padded with zeroes.  Stage 1 loads it
;  contiguously with the Rust stage 2 image which therefore always starts at
;  STAGE2_END.
;
;  Hand-off block layout (see also lib/bootinfo `BiosHandoff`):
;     0x00 u32 kernel_lba
;     0x04 u32 kernel_sectors
;     0x08 u32 stage2_sectors
;     0x0C u32 kernel_size
;     0x10 u32 magic              (written by this file, 0x4B4F5352)
;     0x14 u32 e820_count
;     0x18 u32 e820_addr
;     0x1C u32 vbe_mode_info
;     0x20 u32 vbe_mode
;     0x24 u32 vbe_pitch
;     0x28 u64 rsdp
;     0x30 u64 kernel_phys
;     0x38 u64 kernel_size
;     0x40 u32 boot_drive
; ===========================================================================

format binary as 'bin'
use16
org 0x8000

HANDOFF       = 0x4F00         ; hand-off block filled by stage 1
VBE_INFO      = 0x4000         ; VBE mode info block (256 bytes)
E820_BUF      = 0x5100         ; E820 entries, 128 * 24 bytes
E820_MAX      = 128
VBE_MODE_LIST = 0x4200         ; up to 128 mode numbers, then 0xFFFF
KERNEL_DEST   = 0x00200000     ; 2 MiB, must match kernel/linker.ld
STAGE2_END    = 0x10000        ; start of the Rust stage 2 image

PML4          = 0x00080000
PDPT          = 0x00081000
PD_BASE       = 0x00082000     ; four page directories, 4 GiB of 2 MiB pages

start:
        cli
        xor     ax, ax
        mov     ds, ax
        mov     es, ax
        mov     ss, ax
        mov     sp, 0x7C00
        sti
        cld

        mov     si, msg_hello
        call    print

        call    enable_a20
        call    collect_e820
        call    find_rsdp

        mov     si, msg_video
        call    print
        call    setup_vbe

        mov     si, msg_pmode
        call    print

        jmp     enter_long_mode

; ---------------------------------------------------------------------------
; A20
; ---------------------------------------------------------------------------
enable_a20:
        in      al, 0x92
        test    al, 2
        jnz     .done
        or      al, 2
        and     al, 0xFE
        out     0x92, al
.done:
        ret

; ---------------------------------------------------------------------------
; INT 15h / E820
; ---------------------------------------------------------------------------
collect_e820:
        mov     di, E820_BUF
        xor     ebx, ebx
        xor     bp, bp                  ; entry counter
.next:
        mov     eax, 0xE820
        mov     edx, 0x534D4150         ; 'SMAP'
        mov     ecx, 24
        mov     dword [es:di + 20], 1   ; ask for ACPI 3 extended attributes
        int     0x15
        jc      .done
        cmp     eax, 0x534D4150
        jne     .done
        test    byte [es:di + 20], 1    ; bit 0 set: entry is to be ignored
        jz      .skip
        inc     bp
        add     di, 24
        cmp     bp, E820_MAX
        jae     .done
.skip:
        test    ebx, ebx
        jz      .done
        jmp     .next
.done:
        mov     [e820_count], bp
        ret

; ---------------------------------------------------------------------------
; VBE
;
; Walk the mode list the controller reports and pick the largest mode that
;   * is supported (mode attribute bit 0),
;   * has a linear framebuffer (mode attribute bit 7),
;   * uses 32 bits per pixel,
; and whose resolution fits in the 1280x800 we cap ourselves at, so that the
; text console keeps a sane number of columns.
;
; VBE_MODE_LIST is a scratch buffer for the mode numbers, VBE_INFO holds the
; controller info and later the mode info of the mode we picked.
; ---------------------------------------------------------------------------
setup_vbe:
        mov     word [vbe_mode], 0xFFFF
        mov     word [best_mode], 0xFFFF
        mov     dword [best_area], 0

        mov     di, VBE_INFO
        mov     dword [es:di], 0x32454256     ; 'VBE2'
        mov     ax, 0x4F00
        int     0x10
        cmp     ax, 0x004F
        jne     .no_vbe
        mov     ax, [es:VBE_INFO + 4]         ; VBE version
        cmp     ax, 0x0200
        jb      .no_vbe

        ; Copy the mode list into our own buffer: the pointer is a far pointer
        ; into ROM and we want to keep es pointing at segment 0.
        mov     eax, [es:VBE_INFO + 0x0E]     ; VideoModePtr offset
        mov     ecx, eax
        and     ecx, 0xFFFF
        shr     eax, 16
        shl     eax, 4
        add     eax, ecx                      ; linear address of the list
        mov     esi, eax
        mov     edi, VBE_MODE_LIST
        mov     ecx, 128
.copy_modes:
        mov     ax, [esi]
        mov     [edi], ax
        cmp     ax, 0xFFFF
        je      .modes_copied
        add     esi, 2
        add     edi, 2
        loop    .copy_modes
        mov     word [edi], 0xFFFF
.modes_copied:

        mov     si, VBE_MODE_LIST
.try:
        movzx   ecx, word [si]
        cmp     cx, 0xFFFF
        je      .scan_done
        add     si, 2
        mov     [current_mode], cx

        mov     di, VBE_INFO
        mov     ax, 0x4F01
        int     0x10
        cmp     ax, 0x004F
        jne     .try

        mov     ax, [es:VBE_INFO + 0x00]      ; mode attributes
        test    ax, 0x0001                    ; supported
        jz      .try
        test    ax, 0x0080                    ; linear framebuffer available
        jz      .try
        mov     al, [es:VBE_INFO + 0x19]      ; bits per pixel
        cmp     al, 32
        jne     .try
        mov     ax, [es:VBE_INFO + 0x10]      ; bytes per scan line
        test    ax, ax
        jz      .try
        cmp     dword [es:VBE_INFO + 0x28], 0 ; physical base address
        je      .try

        movzx   eax, word [es:VBE_INFO + 0x12] ; width
        movzx   edx, word [es:VBE_INFO + 0x14] ; height
        cmp     eax, MAX_WIDTH
        ja      .try
        cmp     edx, MAX_HEIGHT
        ja      .try
        imul    eax, edx
        cmp     eax, [best_area]
        jbe     .try
        mov     [best_area], eax
        movzx   eax, word [current_mode]
        mov     [best_mode], ax
        jmp     .try

.scan_done:
        mov     ax, [best_mode]
        cmp     ax, 0xFFFF
        je      .no_vbe

        ; Re-read the mode info of the winner: the loop above left the block
        ; holding whichever mode it looked at last.
        mov     di, VBE_INFO
        mov     cx, ax
        mov     ax, 0x4F01
        int     0x10
        cmp     ax, 0x004F
        jne     .no_vbe

        mov     cx, [best_mode]
        mov     bx, cx
        or      bx, 0x4000                    ; request linear framebuffer
        mov     ax, 0x4F02
        int     0x10
        cmp     ax, 0x004F
        jne     .no_vbe

        mov     [vbe_mode], cx
        mov     ax, [es:VBE_INFO + 0x10]
        mov     [vbe_pitch], ax
        mov     eax, [es:VBE_INFO + 0x12]
        mov     [vbe_width], eax
        mov     eax, [es:VBE_INFO + 0x14]
        mov     [vbe_height], eax
        mov     eax, [es:VBE_INFO + 0x28]
        mov     [vbe_base], eax
        ret

.no_vbe:
        mov     word [vbe_mode], 0xFFFF
        ret

; ---------------------------------------------------------------------------
; Find the ACPI RSDP in the EBDA and the BIOS ROM area
; ---------------------------------------------------------------------------
find_rsdp:
        mov     dword [rsdp], 0

        mov     ax, [0x040E]            ; EBDA segment
        test    ax, ax
        jz      .rom
        mov     es, ax
        xor     di, di
        mov     cx, 1024 / 16
        call    scan_rsdp
        jnc     .found

.rom:
        xor     ax, ax
        mov     es, ax
        mov     di, 0xE000
        mov     cx, (0x10000 - 0xE000) / 16
        call    scan_rsdp
        jnc     .found
        xor     ax, ax
        mov     es, ax
        ret
.found:
        movzx   eax, word [rsdp_seg]
        shl     eax, 4
        movzx   ecx, word [rsdp]
        add     eax, ecx
        mov     [rsdp], eax
        xor     ax, ax
        mov     es, ax
        ret

; Scan ES:DI .. ES:DI+CX*16 for the "RSD PTR " signature, 16 byte aligned.
scan_rsdp:
        push    di
        push    cx
.scan:
        cmp     dword [es:di], 0x20445352  ; 'RSD '
        jne     .next
        cmp     dword [es:di + 4], 0x20525450 ; 'PTR '
        jne     .next
        mov     [rsdp_seg], es
        mov     [rsdp], edi
        pop     cx
        pop     di
        clc
        ret
.next:
        add     di, 16
        loop    .scan
        pop     cx
        pop     di
        stc
        ret

; ---------------------------------------------------------------------------
; Long mode
; ---------------------------------------------------------------------------
enter_long_mode:
        cli
        lgdt    [gdt_desc]
        mov     eax, cr0
        or      eax, 1
        mov     cr0, eax
        jmp     0x08:pm32

use32
pm32:
        mov     ax, 0x10
        mov     ds, ax
        mov     es, ax
        mov     fs, ax
        mov     gs, ax
        mov     ss, ax

        ; --- build page tables: identity map the first 4 GiB ---------------
        mov     edi, PML4
        xor     eax, eax
        mov     ecx, (PD_BASE + 0x4000 - PML4) / 4
        rep     stosd

        mov     dword [PML4], PDPT or 0x03
        mov     eax, PD_BASE or 0x03
        mov     ecx, 4
        mov     edi, PDPT
.fill_pdpt:
        mov     [edi], eax
        add     eax, 0x1000
        add     edi, 8
        loop    .fill_pdpt

        mov     edi, PD_BASE
        mov     eax, 0x83               ; present, rw, 2 MiB page
        mov     ecx, 2048               ; 4 * 512 entries = 4 GiB
.fill_pd:
        mov     [edi], eax
        add     eax, 0x200000
        add     edi, 8
        loop    .fill_pd

        ; --- enable PAE, set LME, enable paging ---------------------------
        mov     eax, PML4
        mov     cr3, eax
        mov     eax, cr4
        or      eax, 0x20               ; PAE
        mov     cr4, eax

        mov     ecx, 0xC0000080         ; EFER
        rdmsr
        or      eax, 0x100              ; LME
        wrmsr

        mov     eax, cr0
        or      eax, 0x80000000         ; PG
        mov     cr0, eax

        push    dword 0x18              ; 64 bit code selector
        push    dword long_entry
        retf

use64
long_entry:
        mov     ax, 0x20
        mov     ds, ax
        mov     es, ax
        mov     fs, ax
        mov     gs, ax
        mov     ss, ax
        ; Enable the FPU and SSE.  The Rust stage 2 (and the kernel) contain
        ; compiler generated SSE2 code for memcpy/memset, which faults with
        ; #UD until CR0.EM is clear and CR4.OSFXSR is set.
        mov     rax, cr0
        and     rax, 0xFFFFFFFFFFFFFFFB ; clear EM (bit 2)
        or      rax, 0x2                ; set MP (bit 1)
        mov     cr0, rax
        mov     rax, cr4
        or      rax, 0x600              ; OSFXSR (bit 9) | OSXMMEXCPT (bit 10)
        mov     cr4, rax

        mov     rsp, 0x0009F000         ; scratch stack above the page tables

        mov     dword [HANDOFF + 0x10], 0x4B4F5352   ; 'KOSR'
        movzx   eax, word [e820_count]
        mov     [HANDOFF + 0x14], eax
        mov     eax, E820_BUF
        mov     [HANDOFF + 0x18], eax
        mov     eax, VBE_INFO
        mov     [HANDOFF + 0x1C], eax
        movzx   eax, word [vbe_mode]
        mov     [HANDOFF + 0x20], eax
        movzx   eax, word [vbe_pitch]
        mov     [HANDOFF + 0x24], eax
        mov     eax, [rsdp]
        mov     [HANDOFF + 0x28], rax
        mov     qword [HANDOFF + 0x30], KERNEL_DEST
        mov     eax, [HANDOFF + 0x0C]
        mov     [HANDOFF + 0x38], rax

        mov     rax, STAGE2_END
        jmp     rax

fatal:
        cli
        hlt
        jmp     fatal

; ---------------------------------------------------------------------------
; 16 bit helpers
; ---------------------------------------------------------------------------
print:
        push    ax
        push    si
.next:
        lodsb
        test    al, al
        jz      .done
        mov     ah, 0x0E
        mov     bx, 0x0007
        int     0x10
        jmp     .next
.done:
        pop     si
        pop     ax
        ret

; ---------------------------------------------------------------------------
; Data
; ---------------------------------------------------------------------------
msg_hello   db "KOSMOS stage2", 13, 10, 0
msg_video   db "setting video mode", 13, 10, 0
msg_pmode   db "entering long mode", 13, 10, 0

; Resolution cap for the text console: 1280x800 keeps 106x50 cells at the
; usual 6x8 font, which is what the framebuffer console expects.
MAX_WIDTH   = 1280
MAX_HEIGHT  = 800

best_mode   dw 0xFFFF
best_area   dd 0
current_mode dw 0
vbe_width   dd 0
vbe_height  dd 0
vbe_base    dd 0

e820_count  dw 0
rsdp        dd 0
rsdp_seg    dw 0
vbe_mode    dw 0xFFFF
vbe_pitch   dw 0

align 8
gdt:
        dq 0                            ; 0x00 null
        dq 0x00CF9A000000FFFF           ; 0x08 32 bit code
        dq 0x00CF92000000FFFF           ; 0x10 32 bit data
        dq 0x00209A0000000000           ; 0x18 64 bit code
        dq 0x0000920000000000           ; 0x20 64 bit data
gdt_end:

gdt_desc:
        dw gdt_end - gdt - 1
        dd gdt

; Pad the file to exactly 32 KiB so that the Rust stage 2 always starts at
; STAGE2_END.
        times 0x8000 - ($ - $$) db 0
