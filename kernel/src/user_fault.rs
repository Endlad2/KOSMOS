//! Top-level Win32 exception filters for user-mode hardware faults. A failed
//! user program must not take down the kernel's desktop.
use crate::arch::cpu::idt::InterruptFrame;
use kosmos_win32::{crt_process, msvcrt};

static mut FILTER_RUNNING: Option<u32> = None;

pub(crate) fn reset(pid: u32) {
    let filtering = unsafe { &mut *core::ptr::addr_of_mut!(FILTER_RUNNING) };
    if *filtering == Some(pid) {
        *filtering = None;
    }
}

pub(crate) fn handle(frame: &mut InterruptFrame) {
    let status: u32 = match frame.vector {
        0 => 0xc0000094,       // integer divide by zero
        3 => 0x80000003,       // breakpoint
        6 => 0xc000001d,       // illegal instruction
        16 | 19 => 0xc0000090, // arithmetic fault, subtype not known
        _ => 0xc0000005,       // access violation
    };
    let pid = crate::pe_loader::current_pid();
    let filter = crt_process::exception_filter();
    if filter != 0 && unsafe { FILTER_RUNNING != Some(pid) } {
        unsafe { FILTER_RUNNING = Some(pid) };
        let resume = invoke_filter(frame, filter, status);
        reset(pid);
        if resume {
            return;
        }
    }
    crate::process::exit(status as i32);
}

fn invoke_filter(frame: &mut InterruptFrame, filter: usize, status: u32) -> bool {
    // EXCEPTION_POINTERS, EXCEPTION_RECORD64, then aligned AMD64 CONTEXT.
    const RECORD: usize = 0x10;
    const CONTEXT: usize = 0xb0;
    const LENGTH: usize = CONTEXT + 1232;
    let raw = msvcrt::c_malloc(LENGTH).cast::<u8>();
    if raw.is_null() {
        return false;
    }
    let bytes = unsafe { core::slice::from_raw_parts_mut(raw, LENGTH) };
    bytes.fill(0);
    fn write(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn read(bytes: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }
    write(bytes, 0, raw as u64 + RECORD as u64);
    write(bytes, 8, raw as u64 + CONTEXT as u64);
    write(bytes, RECORD, u64::from(status));
    write(bytes, RECORD + 16, frame.rip);
    if frame.vector == 14 {
        let address: u64;
        unsafe {
            core::arch::asm!("mov {}, cr2", out(reg) address, options(nostack,preserves_flags))
        };
        write(bytes, RECORD + 24, 2);
        let mode = if frame.error_code & 16 != 0 {
            8
        } else if frame.error_code & 2 != 0 {
            1
        } else {
            0
        };
        write(bytes, RECORD + 32, mode);
        write(bytes, RECORD + 40, address);
    }
    let c = &mut bytes[CONTEXT..];
    c[48..52].copy_from_slice(&0x00100003u32.to_le_bytes()); // AMD64 CONTROL | INTEGER
    c[56..58].copy_from_slice(&(frame.cs as u16).to_le_bytes());
    c[66..68].copy_from_slice(&(frame.ss as u16).to_le_bytes());
    c[68..72].copy_from_slice(&(frame.rflags as u32).to_le_bytes());
    let regs = [
        frame.rax, frame.rcx, frame.rdx, frame.rbx, frame.rsp, frame.rbp, frame.rsi, frame.rdi,
        frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15,
        frame.rip,
    ];
    for (i, r) in regs.into_iter().enumerate() {
        write(c, 120 + i * 8, r);
    }
    // End the slice borrow before entering user code that may mutate CONTEXT.
    let disposition =
        crate::callbacks::invoke(filter as u64, [raw as u64, 0, 0, 0], None).unwrap_or(0) as i32;
    let mut resume = false;
    if disposition == -1 {
        let c = unsafe { core::slice::from_raw_parts(raw.add(CONTEXT), LENGTH - CONTEXT) };
        let ip = read(c, 248);
        let sp = read(c, 152);
        if crate::syscall::user_pointer(ip, 1).is_some()
            && crate::syscall::user_pointer(sp, 8).is_some()
        {
            frame.rax = read(c, 120);
            frame.rcx = read(c, 128);
            frame.rdx = read(c, 136);
            frame.rbx = read(c, 144);
            frame.rsp = sp;
            frame.rbp = read(c, 160);
            frame.rsi = read(c, 168);
            frame.rdi = read(c, 176);
            frame.r8 = read(c, 184);
            frame.r9 = read(c, 192);
            frame.r10 = read(c, 200);
            frame.r11 = read(c, 208);
            frame.r12 = read(c, 216);
            frame.r13 = read(c, 224);
            frame.r14 = read(c, 232);
            frame.r15 = read(c, 240);
            frame.rip = ip;
            // Do not let a filter modify privilege-sensitive RFLAGS bits.
            let user = u64::from(u32::from_le_bytes(c[68..72].try_into().unwrap()));
            frame.rflags = (frame.rflags & !0xcd5) | (user & 0xcd5);
            resume = true;
        }
    }
    msvcrt::c_free(raw.cast());
    resume
}
