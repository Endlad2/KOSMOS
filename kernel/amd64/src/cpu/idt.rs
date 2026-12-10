//! Interrupt descriptor table, exception and IRQ entry points.
//!
//! Every vector has a tiny assembly stub that normalises the stack (pushes a
//! dummy error code when the CPU does not provide one), saves all general
//! purpose registers and calls [`interrupt_dispatch`].  Rust code therefore
//! always sees the same [`InterruptFrame`] layout.

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::cpu::pic;

/// Register state pushed by our stubs plus the frame the CPU pushed itself.
///
/// Field order matches the `push` sequence in `isr_common`, lowest address
/// first.  Do not reorder without changing the assembly.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct InterruptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    /// Interrupt vector number.
    pub vector: u64,
    /// Error code, zero when the vector does not push one.
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Legacy x87/SSE state saved on the interrupt stack (FXSAVE64 layout).
#[repr(C, align(16))]
pub struct FxState {
    prefix: core::mem::MaybeUninit<[u8; 160]>,
    pub xmm: [[u8; 16]; 16],
    tail: core::mem::MaybeUninit<[u8; 96]>,
}

impl FxState {
    /// Reset the user's x87/SSE control words without changing XMM values.
    pub fn reset_fp_env(&mut self) {
        let ptr = self.prefix.as_mut_ptr().cast::<u8>();
        unsafe {
            ptr.cast::<u16>().write_unaligned(0x037f);
            ptr.add(2).write_bytes(0,22);
            ptr.add(24).cast::<u32>().write_unaligned(0x1f80);
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<FxState>() == 512);
    assert!(core::mem::offset_of!(FxState, xmm) == 160);
};

global_asm!(
    r#"
    .global isr0
isr0:
    push 0
    push 0
    jmp isr_common
    .global isr1
isr1:
    push 0
    push 1
    jmp isr_common
    .global isr2
isr2:
    push 0
    push 2
    jmp isr_common
    .global isr3
isr3:
    push 0
    push 3
    jmp isr_common
    .global isr4
isr4:
    push 0
    push 4
    jmp isr_common
    .global isr5
isr5:
    push 0
    push 5
    jmp isr_common
    .global isr6
isr6:
    push 0
    push 6
    jmp isr_common
    .global isr7
isr7:
    push 0
    push 7
    jmp isr_common
    .global isr8
isr8:
    push 8
    jmp isr_common
    .global isr9
isr9:
    push 0
    push 9
    jmp isr_common
    .global isr10
isr10:
    push 10
    jmp isr_common
    .global isr11
isr11:
    push 11
    jmp isr_common
    .global isr12
isr12:
    push 12
    jmp isr_common
    .global isr13
isr13:
    push 13
    jmp isr_common
    .global isr14
isr14:
    push 14
    jmp isr_common
    .global isr15
isr15:
    push 0
    push 15
    jmp isr_common
    .global isr16
isr16:
    push 0
    push 16
    jmp isr_common
    .global isr17
isr17:
    push 17
    jmp isr_common
    .global isr18
isr18:
    push 0
    push 18
    jmp isr_common
    .global isr19
isr19:
    push 0
    push 19
    jmp isr_common
    .global isr20
isr20:
    push 0
    push 20
    jmp isr_common
    .global isr21
isr21:
    push 21
    jmp isr_common
    .global isr22
isr22:
    push 0
    push 22
    jmp isr_common
    .global isr23
isr23:
    push 0
    push 23
    jmp isr_common
    .global isr24
isr24:
    push 0
    push 24
    jmp isr_common
    .global isr25
isr25:
    push 0
    push 25
    jmp isr_common
    .global isr26
isr26:
    push 0
    push 26
    jmp isr_common
    .global isr27
isr27:
    push 0
    push 27
    jmp isr_common
    .global isr28
isr28:
    push 0
    push 28
    jmp isr_common
    .global isr29
isr29:
    push 29
    jmp isr_common
    .global isr30
isr30:
    push 30
    jmp isr_common
    .global isr31
isr31:
    push 0
    push 31
    jmp isr_common
    .global isr32
isr32:
    push 0
    push 32
    jmp isr_common
    .global isr33
isr33:
    push 0
    push 33
    jmp isr_common
    .global isr34
isr34:
    push 0
    push 34
    jmp isr_common
    .global isr35
isr35:
    push 0
    push 35
    jmp isr_common
    .global isr36
isr36:
    push 0
    push 36
    jmp isr_common
    .global isr37
isr37:
    push 0
    push 37
    jmp isr_common
    .global isr38
isr38:
    push 0
    push 38
    jmp isr_common
    .global isr39
isr39:
    push 0
    push 39
    jmp isr_common
    .global isr40
isr40:
    push 0
    push 40
    jmp isr_common
    .global isr41
isr41:
    push 0
    push 41
    jmp isr_common
    .global isr42
isr42:
    push 0
    push 42
    jmp isr_common
    .global isr43
isr43:
    push 0
    push 43
    jmp isr_common
    .global isr44
isr44:
    push 0
    push 44
    jmp isr_common
    .global isr45
isr45:
    push 0
    push 45
    jmp isr_common
    .global isr46
isr46:
    push 0
    push 46
    jmp isr_common
    .global isr47
isr47:
    push 0
    push 47
    jmp isr_common

.global isr128
isr128:
    push 0
    push 128
    jmp isr_common

.global isr_default
isr_default:
    push 0
    push -1
    jmp isr_common

.global isr_common
isr_common:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    mov rbp, rsp
    and rsp, 0xFFFFFFFFFFFFFFF0
    sub rsp, 512
    fxsave64 [rsp]
    mov rsi, rsp
    # Do not let the interrupted program's rounding mode or unmasked
    # exceptions leak into kernel code. The original state is restored below.
    fninit
    ldmxcsr [rip + kosmos_default_mxcsr]
    cld
    call interrupt_dispatch
    fxrstor64 [rsp]
    mov rsp, rbp

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax

    add rsp, 16
    iretq

    .pushsection .rodata
    .p2align 2
kosmos_default_mxcsr:
    .long 0x1f80
    .popsection
"#
);

extern "C" {
    /// System call stub: a normal interrupt stub, but reachable from ring 3.
    fn isr128();
    fn isr0();
    fn isr1();
    fn isr2();
    fn isr3();
    fn isr4();
    fn isr5();
    fn isr6();
    fn isr7();
    fn isr8();
    fn isr9();
    fn isr10();
    fn isr11();
    fn isr12();
    fn isr13();
    fn isr14();
    fn isr15();
    fn isr16();
    fn isr17();
    fn isr18();
    fn isr19();
    fn isr20();
    fn isr21();
    fn isr22();
    fn isr23();
    fn isr24();
    fn isr25();
    fn isr26();
    fn isr27();
    fn isr28();
    fn isr29();
    fn isr30();
    fn isr31();
    fn isr32();
    fn isr33();
    fn isr34();
    fn isr35();
    fn isr36();
    fn isr37();
    fn isr38();
    fn isr39();
    fn isr40();
    fn isr41();
    fn isr42();
    fn isr43();
    fn isr44();
    fn isr45();
    fn isr46();
    fn isr47();
    fn isr_default();
}

/// One IDT gate, in the format the CPU expects.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn empty() -> Self {
        Self { offset_low: 0, selector: 0, ist: 0, attributes: 0, offset_mid: 0, offset_high: 0, reserved: 0 }
    }

    /// Build an interrupt gate that user code may invoke with `int`.
    ///
    /// Only the system call vector uses this: every other gate stays at DPL 0,
    /// so a stray `int` from ring 3 faults instead of entering the kernel.
    fn user_gate(handler: u64, selector: u16) -> Self {
        let mut entry = Self::interrupt_gate(handler, selector);
        entry.attributes = 0xEE; // present, DPL 3, 32 bit interrupt gate
        entry
    }

    /// Build an interrupt gate: DPL 0, clears the interrupt flag on entry.
    fn interrupt_gate(handler: u64, selector: u16) -> Self {
        Self {
            offset_low: handler as u16,
            selector,
            ist: 0,
            attributes: 0x8E,
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

/// The IDT itself: 256 gates.
static mut IDT: [IdtEntry; 256] = [IdtEntry::empty(); 256];

/// Pointer structure loaded with `lidt`.
#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

/// Counts how many timer interrupts have been handled.
pub static TICKS: AtomicU64 = AtomicU64::new(0);
/// Counts every interrupt that reached the dispatcher.
pub static INTERRUPTS: AtomicU64 = AtomicU64::new(0);

/// Load the IDT.  Requires the GDT to be set up already because the gates
/// reference selector 0x08.
pub fn init() {
    let table: &mut [IdtEntry; 256] = unsafe { &mut *core::ptr::addr_of_mut!(IDT) };
    for (vector, entry) in table.iter_mut().enumerate() {
        if vector as u64 == crate::cpu::syscall::VECTOR {
            *entry = IdtEntry::user_gate(isr128 as *const () as u64, 0x08);
            continue;
        }
        let handler = if vector < 48 {
            let handlers = [
        isr0 as *const () as u64,
        isr1 as *const () as u64,
        isr2 as *const () as u64,
        isr3 as *const () as u64,
        isr4 as *const () as u64,
        isr5 as *const () as u64,
        isr6 as *const () as u64,
        isr7 as *const () as u64,
        isr8 as *const () as u64,
        isr9 as *const () as u64,
        isr10 as *const () as u64,
        isr11 as *const () as u64,
        isr12 as *const () as u64,
        isr13 as *const () as u64,
        isr14 as *const () as u64,
        isr15 as *const () as u64,
        isr16 as *const () as u64,
        isr17 as *const () as u64,
        isr18 as *const () as u64,
        isr19 as *const () as u64,
        isr20 as *const () as u64,
        isr21 as *const () as u64,
        isr22 as *const () as u64,
        isr23 as *const () as u64,
        isr24 as *const () as u64,
        isr25 as *const () as u64,
        isr26 as *const () as u64,
        isr27 as *const () as u64,
        isr28 as *const () as u64,
        isr29 as *const () as u64,
        isr30 as *const () as u64,
        isr31 as *const () as u64,
        isr32 as *const () as u64,
        isr33 as *const () as u64,
        isr34 as *const () as u64,
        isr35 as *const () as u64,
        isr36 as *const () as u64,
        isr37 as *const () as u64,
        isr38 as *const () as u64,
        isr39 as *const () as u64,
        isr40 as *const () as u64,
        isr41 as *const () as u64,
        isr42 as *const () as u64,
        isr43 as *const () as u64,
        isr44 as *const () as u64,
        isr45 as *const () as u64,
        isr46 as *const () as u64,
        isr47 as *const () as u64,
            ];
            handlers[vector]
        } else {
            isr_default as *const () as u64
        };
        *entry = IdtEntry::interrupt_gate(handler, 0x08);
    }

    let pointer = IdtPointer { limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16, base: table.as_ptr() as u64 };
    // SAFETY: the table is static, fully initialised and 256 entries long.
    unsafe {
        core::arch::asm!("lidt [{ptr}]", ptr = in(reg) &pointer, options(readonly, nostack, preserves_flags));
    }
}

/// Human readable name for an exception vector, if it is one.
fn exception_name(vector: u64) -> Option<(&'static str, &'static str)> {
    match vector {
        0 => Some(("#DE", "Division Error")),
        1 => Some(("#DB", "Debug")),
        2 => Some(("NMI", "Non Maskable Interrupt")),
        3 => Some(("#BP", "Breakpoint")),
        4 => Some(("#OF", "Overflow")),
        5 => Some(("#BR", "Bound Range Exceeded")),
        6 => Some(("#UD", "Invalid Opcode")),
        7 => Some(("#NM", "Device Not Available")),
        8 => Some(("#DF", "Double Fault")),
        9 => Some(("-", "Coprocessor Segment Overrun")),
        10 => Some(("#TS", "Invalid TSS")),
        11 => Some(("#NP", "Segment Not Present")),
        12 => Some(("#SS", "Stack Segment Fault")),
        13 => Some(("#GP", "General Protection Fault")),
        14 => Some(("#PF", "Page Fault")),
        15 => Some(("-", "Reserved")),
        16 => Some(("#MF", "x87 Floating Point Error")),
        17 => Some(("#AC", "Alignment Check")),
        18 => Some(("#MC", "Machine Check")),
        19 => Some(("#XM", "SIMD Floating Point Error")),
        20 => Some(("#VE", "Virtualisation Exception")),
        21 => Some(("#CP", "Control Protection Exception")),
        22 => Some(("-", "Reserved")),
        23 => Some(("-", "Reserved")),
        24 => Some(("-", "Reserved")),
        25 => Some(("-", "Reserved")),
        26 => Some(("-", "Reserved")),
        27 => Some(("-", "Reserved")),
        28 => Some(("#HV", "Hypervisor Injection")),
        29 => Some(("#VC", "VMM Communication")),
        30 => Some(("#SX", "Security Exception")),
        31 => Some(("-", "Reserved")),
        _ => None,
    }
}

type UserFaultHandler = fn(&mut InterruptFrame);
static USER_FAULT_HANDLER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn install_user_fault_handler(handler: UserFaultHandler) {
    USER_FAULT_HANDLER.store(handler as usize, Ordering::Release);
}

/// Called from `isr_common` with a pointer to the saved frame.
///
/// # Safety
/// Only the assembly stub may call this, with a valid frame pointer.
#[no_mangle]
pub unsafe extern "C" fn interrupt_dispatch(frame: *mut InterruptFrame, fx: *mut FxState) {
    // SAFETY: the stub passes a pointer to a frame it just built on the stack.
    let frame = unsafe { &mut *frame };
    INTERRUPTS.fetch_add(1, Ordering::Relaxed);

    match frame.vector {
        32..=47 => {
            let irq = (frame.vector - 32) as u8;
            if irq == 0 {
                TICKS.fetch_add(1, Ordering::Relaxed);
            }
            crate::cpu::irq::handle(irq);
            pic::end_of_interrupt(irq);
        }
        vector if vector as u64 == crate::cpu::syscall::VECTOR => {
            crate::cpu::syscall::dispatch(frame, &mut *fx);
        }
        0..=31 => {
            let (short, long) = exception_name(frame.vector).unwrap_or(("exception", ""));
            if frame.cs & 3 == 3 && !matches!(frame.vector, 2 | 8 | 18) {
                let handler = USER_FAULT_HANDLER.load(Ordering::Acquire);
                if handler != 0 {
                    let handler: UserFaultHandler = unsafe { core::mem::transmute(handler) };
                    handler(frame);
                    return;
                }
            }
            // The log line goes out first: it is what the crash dump will show,
            // and it has the register state a debugger needs.
            kosmos_log::write_args(format_args!(
                "\n*** CPU exception {} ({}) vector={} error={:#x}\n    rip={:#x} cs={:#x} rflags={:#x} rsp={:#x}\n",
                short, long, frame.vector, frame.error_code, frame.rip, frame.cs, frame.rflags, frame.rsp
            ));

            // A CPU exception is a crash, so it gets the crash screen rather
            // than a silent halt: the stop code names the fault, which is the
            // one thing a user can report.
            let stop_code = crate::cpu::exception_stop_code(frame.vector);
            crate::cpu::crash(stop_code, long);
        }
        _ => {
            kosmos_log::write_args(format_args!("*** spurious vector {}\n", frame.vector));
        }
    }
}
