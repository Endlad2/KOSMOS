//! Loading and running Windows PE images.
//!
//! This is what makes KOSMOS able to run Windows programs: read a PE32+ image
//! from the volume, map its sections into a fresh address space, bind its
//! imports against the Win32 subsystem, and jump to its entry point in ring 3
//! with the Windows x64 calling convention.
//!
//! The pieces live in different crates on purpose:
//!
//! * [`kosmos_pe`] parses and maps the image and knows nothing about KOSMOS,
//! * [`kosmos_win32`] resolves imports and knows nothing about memory,
//! * this module owns the address space and hands the image to the loader.
//!
//! # Where an image goes
//!
//! A PE image has a *preferred* base address.  KOSMOS maps it wherever it likes
//! and applies the base relocations, because a program that insists on a
//! particular address is a program that will not run next to another one.  The
//! user space starts at [`IMAGE_BASE`](crate::process::IMAGE_BASE) and images
//! are placed at two megabyte intervals, which keeps every image on its own
//! huge page boundary.

use alloc::string::String;
use alloc::vec::Vec;

use kosmos_log::{kdebug, kerror, kinfo, kwarn};
use kosmos_pe::{ImportName, PeError};

use crate::memory::frames;
use crate::memory::paging::{self, PAGE_SIZE};
use crate::process;

/// Distance between two loaded images, so they never share a page table entry.
const IMAGE_STRIDE: u64 = 2 * 1024 * 1024;

/// Highest number of images that can be loaded at once.
const MAX_IMAGES: usize = 16;

/// Where each loaded image ended up, so imports can be resolved across them.
static mut LOADED: Vec<(String, u64, u64)> = Vec::new();

/// Result of loading an image.
pub struct LoadedImage {
    /// Virtual address the image was mapped at.
    pub base: u64,
    /// Entry point, as a virtual address.
    pub entry: u64,
    /// Size of the image in memory.
    pub size: u64,
    /// Number of imports bound.
    pub imports: usize,
    /// Number of relocations applied.
    pub relocations: usize,
}

/// Map an image at `base`, returning the frames that back it.
///
/// The frames are the caller's to free: a DLL keeps them for the life of the
/// system, a program gives them back when it exits.  The mapping is user
/// accessible and writable, because the loader writes the image into it.
pub fn map_at(
    image: &[u8],
    parsed: &kosmos_pe::Image,
    base: u64,
) -> Result<Vec<u64>, PeError> {
    let size = u64::from(parsed.size_of_image);
    if size == 0 {
        return Err(PeError::BadData);
    }

    let pages = size.div_ceil(PAGE_SIZE);
    let mut mapped = Vec::with_capacity(pages as usize);
    for index in 0..pages {
        let frame = match frames::allocate_zeroed() {
            Some(frame) => frame,
            None => {
                release(base, &mapped);
                return Err(PeError::TooLarge);
            }
        };
        // SAFETY: the caller promised this range is free in user space.
        let ok = unsafe {
            paging::map_page(
                base + index * PAGE_SIZE,
                frame,
                paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_USER,
            )
        };
        if !ok {
            // SAFETY: the frame is ours and unused.
            unsafe { frames::free(frame) };
            release(base, &mapped);
            return Err(PeError::TooLarge);
        }
        mapped.push(frame);
    }

    // SAFETY: the whole image range is mapped and writable in this address
    // space.
    let memory = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, size as usize) };
    if let Err(error) = kosmos_pe::map_image(image, parsed, memory) {
        release(base, &mapped);
        return Err(error);
    }
    Ok(mapped)
}

/// Load a PE image into the current address space.
///
/// The image is mapped at the next free slot in user space and its imports are
/// bound against the Win32 subsystem.
pub fn load(image: &[u8]) -> Result<LoadedImage, PeError> {
    kdebug!("pe: parsing {} bytes", image.len());
    let parsed = kosmos_pe::parse(image)?;
    kdebug!("pe: parsed, image size {:#x}", parsed.size_of_image);
    if parsed.machine != kosmos_pe::MACHINE_AMD64 {
        kerror!("image is for machine {:#x}, not x86-64", parsed.machine);
        return Err(PeError::UnsupportedMachine(parsed.machine));
    }

    // Report all absent dependencies in one run and reject before mapping.
    let mut missing = 0usize;
    kosmos_pe::for_each_import(image, &parsed, |module, name, _| {
        if resolve_import(module, name).is_none() {
            missing += 1;
        }
        Ok(())
    })?;
    if missing != 0 {
        kerror!("win32: {missing} unresolved PE imports");
        return Err(PeError::UnresolvedImport);
    }

    let size = u64::from(parsed.size_of_image);
    if size == 0 {
        return Err(PeError::BadData);
    }

    // Pick a base address that does not collide with an image already loaded.
    // SAFETY: single threaded loader.
    let loaded = unsafe { &*core::ptr::addr_of!(LOADED) };
    if loaded.len() >= MAX_IMAGES {
        return Err(PeError::Unsupported("too many images"));
    }
    // Prefer the address the image was linked for: an image with few or no
    // base relocations must run there.  When that address is not usable - it is
    // outside user space, or another image already occupies it - fall back to
    // the next free slot and relocate.
    let preferred = parsed.image_base;
    let occupied = |base: u64| {
        loaded.iter().any(|(_, start, length)| base < start + length && *start < base + size)
    };
    let mut base = if preferred >= crate::process::IMAGE_BASE
        && preferred < crate::syscall::USER_MAX
        && !occupied(preferred)
    {
        preferred
    } else {
        let mut candidate = process::IMAGE_BASE;
        while occupied(candidate) {
            candidate += IMAGE_STRIDE;
        }
        candidate
    };
    let _ = &mut base;

    // Map the image, then relocate it: the address it was linked for and the
    // address it got are not always the same.
    let mapped = match map_at(image, &parsed, base) {
        Ok(mapped) => mapped,
        Err(error) => return Err(error),
    };

    // SAFETY: the whole image range is mapped and writable in this address
    // space, which is the one the image will run in.
    let memory = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, size as usize) };

    let relocations = match kosmos_pe::apply_relocations(image, &parsed, memory, base) {
        Ok(count) => count,
        Err(error) => {
            release(base, &mapped);
            return Err(error);
        }
    };

    let imports = match kosmos_pe::resolve_imports(image, &parsed, memory, base, |module, name| {
        resolve_import(module, name)
    }) {
        Ok(count) => count,
        Err(error) => {
            release(base, &mapped);
            return Err(error);
        }
    };

    // SAFETY: single threaded loader. Record only complete mappings.
    unsafe {
        (*core::ptr::addr_of_mut!(LOADED)).push((String::from("image"), base, size));
    }

    let entry = base + u64::from(parsed.entry_point);
    kinfo!(
        "loaded PE image: base {base:#x}, entry {entry:#x}, {size} bytes, \
         {imports} imports, {relocations} relocations"
    );

    Ok(LoadedImage { base, entry, size, imports, relocations })
}

/// Resolve one import against the Win32 subsystem.
fn resolve_import(module: &str, name: ImportName<'_>) -> Option<u64> {
    // Imports by ordinal are not supported: the modules KOSMOS provides are
    // documented by name, and a program that imports by ordinal is one we would
    // have to match version for version.
    let Some(symbol) = name.as_str() else {
        kwarn!("win32: import by ordinal {} from {module} is not supported", name.ordinal);
        return None;
    };
    // The import address table receives the address of a thunk inside a DLL on
    // disk, not of the implementation: a user program must enter the kernel
    // through a system call, never by calling kernel code directly.
    match crate::dlls::resolve(module, symbol) {
        Some(address) => Some(address),
        None => {
            kerror!("win32: {module}!{symbol} is not implemented");
            None
        }
    }
}

/// Forget an image, so its address range can be reused.
///
/// The pages themselves are unmapped by the caller: the loader maps them, but
/// the process owns them, and a program that exits takes its memory with it.
pub fn unload(base: u64) {
    // SAFETY: single threaded loader.
    let loaded = unsafe { &mut *core::ptr::addr_of_mut!(LOADED) };
    loaded.retain(|(_, start, _)| *start != base);
}

/// Free the frames backing a partially loaded image.
fn release(base: u64, frames: &[u64]) {
    for (index, &frame) in frames.iter().enumerate() {
        // SAFETY: only mappings that this invocation created are recorded.
        unsafe {
            paging::unmap_page(base + index as u64 * PAGE_SIZE);
            frames::free(frame);
        }
    }
}
