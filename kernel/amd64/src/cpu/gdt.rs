//! Global descriptor table and task state segment.

use core::mem::size_of;

/// Kernel code selector.
pub const KERNEL_CODE: u16 = 0x08;
/// Kernel data selector.
pub const KERNEL_DATA: u16 = 0x10;
/// User code selector (ring 3).
pub const USER_CODE: u16 = 0x18 | 3;
/// User data selector (ring 3).
pub const USER_DATA: u16 = 0x20 | 3;
/// Task state segment selector.
pub const TSS_SELECTOR: u16 = 0x28;

/// The 64 bit task state segment.
///
/// Only `rsp0` and the interrupt stack table entries are used: KOSMOS does not
/// use hardware task switching.
#[repr(C, packed)]
pub struct TaskStateSegment {
    reserved0: u32,
    /// Stack pointer loaded on a ring 3 -> ring 0 transition.
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    reserved1: u64,
    /// Interrupt stack table.
    pub ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    /// Offset of the I/O permission bitmap, beyond the segment when unused.
    pub iomap_base: u16,
}

impl TaskStateSegment {
    const fn new() -> Self {
        Self {
            reserved0: 0,
            rsp0: 0,
            rsp1: 0,
            rsp2: 0,
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: size_of::<Self>() as u16,
        }
    }
}

/// Number of GDT slots.  The TSS descriptor occupies two of them.
const GDT_ENTRIES: usize = 7;

static mut TSS: TaskStateSegment = TaskStateSegment::new();
static mut GDT: [u64; GDT_ENTRIES] = [0; GDT_ENTRIES];

/// Present, ring 0, 64 bit code segment.
const KERNEL_CODE_ATTR: u64 = 0x00AF_9A00_0000_FFFF;
/// Present, ring 0, 64 bit data segment.
const KERNEL_DATA_ATTR: u64 = 0x00CF_9200_0000_FFFF;
/// Present, ring 3, 64 bit code segment.
const USER_CODE_ATTR: u64 = 0x00AF_FA00_0000_FFFF;
/// Present, ring 3, 64 bit data segment.
const USER_DATA_ATTR: u64 = 0x00CF_F200_0000_FFFF;

/// Build the two halves of a 64 bit TSS descriptor.
fn tss_descriptor(base: u64, limit: u32) -> (u64, u64) {
    let limit = limit as u64;
    let low = (limit & 0xFFFF)
        | ((base & 0xFF_FFFF) << 16)
        | (0x89 << 40) // present, type 9 = available 64 bit TSS
        | (((limit >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    (low, base >> 32)
}

#[repr(C, packed)]
struct GdtPointer {
    limit: u16,
    base: u64,
}

/// Install our own GDT and reload every segment register.
///
/// Called once, first thing in the kernel, while still on the boot loader's
/// stack.
pub fn init() {
    // SAFETY: single threaded early boot, we own both tables.
    unsafe {
        let gdt: &mut [u64; GDT_ENTRIES] = &mut *core::ptr::addr_of_mut!(GDT);
        let tss = &mut *core::ptr::addr_of_mut!(TSS);
        let tss_base = tss as *mut TaskStateSegment as u64;
        let (tss_low, tss_high) =
            tss_descriptor(tss_base, (size_of::<TaskStateSegment>() - 1) as u32);

        gdt[0] = 0;
        gdt[1] = KERNEL_CODE_ATTR;
        gdt[2] = KERNEL_DATA_ATTR;
        gdt[3] = USER_CODE_ATTR;
        gdt[4] = USER_DATA_ATTR;
        gdt[5] = tss_low;
        gdt[6] = tss_high;

        let pointer =
            GdtPointer { limit: (size_of::<[u64; GDT_ENTRIES]>() - 1) as u16, base: gdt.as_ptr() as u64 };

        core::arch::asm!(
            "lgdt [{pointer}]",
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {data:x}",
            "mov es, {data:x}",
            "mov fs, {data:x}",
            "mov gs, {data:x}",
            "mov ss, {data:x}",
            pointer = in(reg) &pointer,
            code = in(reg) KERNEL_CODE as u64,
            data = in(reg) KERNEL_DATA as u64,
            tmp = out(reg) _,
            options(preserves_flags),
        );

        core::arch::asm!("ltr {0:x}", in(reg) TSS_SELECTOR as u64, options(nostack, preserves_flags));
    }
}

/// Set the kernel stack used when an interrupt arrives from ring 3.
///
/// # Safety
/// `stack_top` must point at the top of a valid kernel stack.
pub unsafe fn set_kernel_stack(stack_top: u64) {
    let tss = &mut *core::ptr::addr_of_mut!(TSS);
    tss.rsp0 = stack_top;
}

/// The stack the CPU switches to when an interrupt arrives from ring 3.
pub fn kernel_stack() -> u64 {
    // SAFETY: the TSS is written only through `set_kernel_stack`, which the
    // caller already serialises.
    unsafe { (*core::ptr::addr_of!(TSS)).rsp0 }
}
