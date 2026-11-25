/* Linker script for the BIOS stage 2 (the Rust part).
 *
 * The fasm stage 1 loads the 32 KiB fasm stage 2 at 0x8000 and then this image
 * contiguously, so it always ends up at STAGE2_LOAD_ADDR (0x10000).  It is a
 * flat binary: the first bytes are `_start`, which keeps the entry point equal
 * to the load address.
 */

ENTRY(_start)

SECTIONS
{
    . = 0x00010000;

    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    .bss : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    }

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.gcc_except_table)
        *(.comment)
        *(.note*)
    }
}
