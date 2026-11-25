/* Linker script for the KOSMOS kernel.
 *
 * The kernel is loaded as a flat binary at KERNEL_LOAD_ADDR (2 MiB) and runs
 * from the identity map the boot loader installed, so there is no relocation
 * and no dynamic linking: everything is linked absolute.
 *
 * The first bytes of the image are `_start`, which keeps the flat binary's
 * entry point equal to the load address.
 */

ENTRY(_start)

SECTIONS
{
    . = 0x00200000;

    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
        *(.got .got.plt)
    }

    .bss : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        /* 128 KiB of kernel stack, zeroed together with the rest of .bss. */
        . += 0x20000;
        . = ALIGN(16);
        __stack_top = .;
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
