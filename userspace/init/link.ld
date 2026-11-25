/* Linker script for KOSMOS user programs.
 *
 * A user program is a flat binary loaded at IMAGE_BASE.  Everything it needs is
 * statically linked in: there is no dynamic linker yet, and no shared library
 * mechanism, so the image is self contained.
 */

ENTRY(_start)

SECTIONS
{
    . = 0x0000008000000000;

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
