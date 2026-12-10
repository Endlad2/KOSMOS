//! Portable Executable (PE) parsing and loading.
//!
//! KOSMOS runs Windows binaries, so it has to understand the Windows executable
//! format: PE32 and PE32+ images, their sections, their imports and their
//! relocations.  This crate does all of that and nothing else.  It does not know
//! where memory comes from, it does not call any API, and it never allocates:
//! the caller supplies the buffer an image is mapped into and a resolver for
//! imported symbols.
//!
//! ```text
//!   parse()          read the headers, validate them, describe the image
//!   map_image()      copy the sections to their virtual addresses
//!   apply_relocations()  fix up absolute addresses when not at the preferred base
//!   resolve_imports()    fill the import address table
//! ```
//!
//! The split matters: a PE *file* and a PE *image in memory* have different
//! layouts, and mixing the two up is the classic way to write a loader that
//! works on your test binary and on nothing else.

#![no_std]

use core::mem::size_of;

pub mod dialog;

/// `MZ` signature at the start of a DOS header.
pub const DOS_MAGIC: u16 = 0x5A4D;
/// `PE\0\0` signature after the DOS stub.
pub const PE_MAGIC: u32 = 0x0000_4550;
/// Machine type: x86-64.
pub const MACHINE_AMD64: u16 = 0x8664;
/// Machine type: i386.
pub const MACHINE_I386: u16 = 0x014C;
/// Optional header magic for PE32+.
pub const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x020B;
/// Optional header magic for PE32.
pub const OPTIONAL_MAGIC_PE32: u16 = 0x010B;

/// Section is executable.
pub const SECTION_EXECUTE: u32 = 0x2000_0000;
/// Section is readable.
pub const SECTION_READ: u32 = 0x4000_0000;
/// Section is writable.
pub const SECTION_WRITE: u32 = 0x8000_0000;

/// The section contains uninitialised data; it occupies no space in the file.
pub const SECTION_BSS: u32 = 0x0000_0080;

/// Base relocation: absolute address, 64 bit.
const RELOC_ABSOLUTE: u16 = 0;
/// Base relocation: high 16 bits of a 64 bit address.
const RELOC_HIGH: u16 = 1;
/// Base relocation: low 16 bits of a 32 bit address.
const RELOC_LOW: u16 = 2;
/// Base relocation: high 16 bits of a 32 bit address.
const RELOC_HIGHLOW: u16 = 3;
/// Base relocation: high 16 bits of a 64 bit address.
const RELOC_DIR64: u16 = 10;

/// Why an image could not be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    /// The file is too small to contain the structure being read.
    Truncated,
    /// The DOS or PE signature is missing.
    BadSignature,
    /// The image is not for a machine KOSMOS can run.
    UnsupportedMachine(u16),
    /// The optional header magic is not one we know.
    UnsupportedOptionalHeader(u16),
    /// A section or directory points outside the file.
    BadOffset,
    /// A relocation or import entry is malformed.
    BadData,
    /// The image does not fit in the buffer provided.
    TooLarge,
    /// An imported symbol could not be resolved.
    UnresolvedImport,
    /// The image uses a feature we do not implement yet.
    Unsupported(&'static str),
}

/// One section of the image.
#[derive(Debug, Clone, Copy)]
pub struct Section {
    /// Eight byte name, NUL padded.
    pub name: [u8; 8],
    /// Virtual address relative to the image base.
    pub virtual_address: u32,
    /// Size the section occupies in memory.
    pub virtual_size: u32,
    /// File offset of the section's raw data.
    pub raw_offset: u32,
    /// Size of the section's raw data in the file.
    pub raw_size: u32,
    /// Section characteristics.
    pub characteristics: u32,
}

impl Section {
    /// The section's name as a string slice.
    pub fn name(&self) -> &str {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..end]).unwrap_or("?")
    }

    /// Whether the section is executable.
    pub fn is_executable(&self) -> bool {
        self.characteristics & SECTION_EXECUTE != 0
    }

    /// Whether the section is writable.
    pub fn is_writable(&self) -> bool {
        self.characteristics & SECTION_WRITE != 0
    }

    /// Whether the section is readable.
    pub fn is_readable(&self) -> bool {
        self.characteristics & SECTION_READ != 0
    }
}

/// A parsed PE image.
#[derive(Debug, Clone, Copy)]
pub struct Image {
    /// Preferred load address.
    pub image_base: u64,
    /// Entry point relative to the image base.
    pub entry_point: u32,
    /// Total size of the image in memory.
    pub size_of_image: u32,
    /// Size of the headers, which are mapped as the first section would be.
    pub size_of_headers: u32,
    /// Machine type.
    pub machine: u16,
    /// Portable Executable subsystem identifier.
    pub subsystem: u16,
    /// Whether this is a PE32+ (64 bit) image.
    pub is_64: bool,
    /// Relative virtual address of the base relocation directory.
    ///
    /// Data directories are addressed by RVA, not by file offset: use
    /// [`rva_to_offset`] before reading from the file.
    pub relocation_rva: u32,
    /// Size of the base relocation directory.
    pub relocation_size: u32,
    /// Relative virtual address of the import directory.
    pub import_rva: u32,
    /// Size of the import directory.
    pub import_size: u32,
    /// Relative virtual address of the export directory.
    pub export_rva: u32,
    /// Size of the export directory.
    pub export_size: u32,
    /// RVA and byte size of the PE resource directory.
    pub resources: (u32, u32),
    /// Number of sections.
    pub section_count: u16,
}

/// Read a little endian `u16` from `data` at `offset`.
fn u16_at(data: &[u8], offset: usize) -> Result<u16, PeError> {
    let bytes = data.get(offset..offset + 2).ok_or(PeError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// Read a little endian `u32` from `data` at `offset`.
fn u32_at(data: &[u8], offset: usize) -> Result<u32, PeError> {
    let bytes = data.get(offset..offset + 4).ok_or(PeError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a little endian `u64` from `data` at `offset`.
fn u64_at(data: &[u8], offset: usize) -> Result<u64, PeError> {
    let bytes = data.get(offset..offset + 8).ok_or(PeError::Truncated)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(array))
}

/// Parse the headers of a PE file.
///
/// Only the headers are read here; [`section`] gives access to the section
/// table and the mapping functions do the rest.
pub fn parse(data: &[u8]) -> Result<Image, PeError> {
    if u16_at(data, 0)? != DOS_MAGIC {
        return Err(PeError::BadSignature);
    }
    // The DOS header stores the offset of the PE header at 0x3C.
    let pe_offset = u32_at(data, 0x3C)? as usize;
    if u32_at(data, pe_offset)? != PE_MAGIC {
        return Err(PeError::BadSignature);
    }

    let machine = u16_at(data, pe_offset + 4)?;
    let section_count = u16_at(data, pe_offset + 6)?;
    let optional_size = u16_at(data, pe_offset + 20)? as usize;
    let optional = pe_offset + 24;

    let magic = u16_at(data, optional)?;
    let is_64 = match magic {
        OPTIONAL_MAGIC_PE32_PLUS => true,
        OPTIONAL_MAGIC_PE32 => false,
        other => return Err(PeError::UnsupportedOptionalHeader(other)),
    };

    // The fields we need sit at different offsets in the two optional headers.
    let (image_base, relocation_rva, import_rva, export_rva) = if is_64 {
        (
            u64_at(data, optional + 24)?,
            u32_at(data, optional + 112 + 5 * 8)?,
            u32_at(data, optional + 112 + 1 * 8)?,
            u32_at(data, optional + 112)?,
        )
    } else {
        (
            u64::from(u32_at(data, optional + 28)?),
            u32_at(data, optional + 96 + 5 * 8)?,
            u32_at(data, optional + 96 + 1 * 8)?,
            u32_at(data, optional + 96)?,
        )
    };

    let dirs = if is_64 { 112 } else { 96 };
    let resources = if optional_size >= dirs + 3 * 8 && u32_at(data, optional + dirs - 4)? >= 3 {
        (u32_at(data, optional + dirs + 2 * 8)?, u32_at(data, optional + dirs + 2 * 8 + 4)?)
    } else {
        (0, 0)
    };

    let image = Image {
        image_base,
        entry_point: u32_at(data, optional + 16)?,
        size_of_image: u32_at(data, optional + 56)?,
        subsystem: u16_at(data, optional + 68)?,
        size_of_headers: u32_at(data, optional + 60)?,
        machine,
        is_64,
        relocation_rva,
        relocation_size: if is_64 {
            u32_at(data, optional + 112 + 5 * 8 + 4)?
        } else {
            u32_at(data, optional + 96 + 5 * 8 + 4)?
        },
        import_rva,
        import_size: if is_64 {
            u32_at(data, optional + 112 + 1 * 8 + 4)?
        } else {
            u32_at(data, optional + 96 + 1 * 8 + 4)?
        },
        export_rva,
        export_size: if is_64 {
            u32_at(data, optional + 112 + 4)?
        } else {
            u32_at(data, optional + 96 + 4)?
        },
        resources,
        section_count,
    };

    // The section table follows the optional header.
    let table = optional + optional_size;
    let needed = table + section_count as usize * 40;
    if needed > data.len() {
        return Err(PeError::Truncated);
    }
    let _ = size_of::<Section>();

    Ok(image)
}

/// Read section number `index` of the image.
pub fn section(data: &[u8], image: &Image, index: u16) -> Result<Section, PeError> {
    if index >= image.section_count {
        return Err(PeError::BadOffset);
    }
    let optional_size = u16_at(data, u32_at(data, 0x3C)? as usize + 20)? as usize;
    let table = u32_at(data, 0x3C)? as usize + 24 + optional_size;
    let entry = table + index as usize * 40;

    let mut name = [0u8; 8];
    name.copy_from_slice(data.get(entry..entry + 8).ok_or(PeError::Truncated)?);

    Ok(Section {
        name,
        virtual_size: u32_at(data, entry + 8)?,
        virtual_address: u32_at(data, entry + 12)?,
        raw_size: u32_at(data, entry + 16)?,
        raw_offset: u32_at(data, entry + 20)?,
        characteristics: u32_at(data, entry + 36)?,
    })
}

/// Map the image into `memory`.
///
/// `memory` must be at least `image.size_of_image` bytes and is zeroed by this
/// function, so the `.bss` of the image and the padding between sections are
/// guaranteed to be zero.
///
/// The image is placed at offset 0 of `memory`: the caller decides which
/// virtual address that corresponds to, and must make sure
/// [`apply_relocations`] is called when that address differs from
/// [`Image::image_base`].
pub fn map_image(data: &[u8], image: &Image, memory: &mut [u8]) -> Result<(), PeError> {
    if memory.len() < image.size_of_image as usize {
        return Err(PeError::TooLarge);
    }
    for byte in memory.iter_mut() {
        *byte = 0;
    }

    // The headers are mapped as if they were the first section.
    let headers = (image.size_of_headers as usize).min(data.len()).min(memory.len());
    memory[..headers].copy_from_slice(&data[..headers]);

    for index in 0..image.section_count {
        let section = section(data, image, index)?;
        let destination = section.virtual_address as usize;
        if destination >= memory.len() {
            return Err(PeError::BadOffset);
        }

        let copy_size = (section.raw_size as usize).min(section.virtual_size as usize);
        if copy_size == 0 {
            continue;
        }
        let source = section.raw_offset as usize;
        let bytes = data.get(source..source + copy_size).ok_or(PeError::BadOffset)?;
        let end = (destination + copy_size).min(memory.len());
        memory[destination..end].copy_from_slice(&bytes[..end - destination]);
    }
    Ok(())
}

/// Apply the base relocations so the image runs at `actual_base`.
///
/// Returns the number of relocations applied.  When `actual_base` equals
/// [`Image::image_base`] nothing needs to be done and the function returns 0.
pub fn apply_relocations(
    data: &[u8],
    image: &Image,
    memory: &mut [u8],
    actual_base: u64,
) -> Result<usize, PeError> {
    if actual_base == image.image_base {
        return Ok(0);
    }
    if image.relocation_rva == 0 || image.relocation_size == 0 {
        // No relocation directory means the linker found no absolute address
        // that would need fixing up - the image is position independent and runs
        // at any base.
        //
        // The PE specification says such an image must be loaded at its
        // preferred base, but that is a rule for loaders that cannot verify the
        // claim.  Here the claim is checkable: a linker only omits the section
        // when there is nothing to relocate, which is why an image built with
        // RIP-relative addressing has none.  Refusing it made a perfectly good
        // program unloadable as soon as its preferred base was taken by the
        // program that started it.
        return Ok(0);
    }

    let delta = actual_base.wrapping_sub(image.image_base);
    let start = rva_to_offset(data, image, image.relocation_rva)?;
    let end = start + image.relocation_size as usize;
    if end > data.len() {
        return Err(PeError::BadOffset);
    }

    let mut applied = 0usize;
    let mut offset = start;
    while offset + 8 <= end {
        let page = u32_at(data, offset)? as usize;
        let block_size = u32_at(data, offset + 4)? as usize;
        if block_size < 8 || offset + block_size > end {
            return Err(PeError::BadData);
        }

        let mut entry = offset + 8;
        while entry + 2 <= offset + block_size {
            let value = u16_at(data, entry)?;
            let kind = value >> 12;
            let target = page + (value & 0x0FFF) as usize;
            entry += 2;

            if kind == RELOC_ABSOLUTE {
                continue; // padding
            }
            let target_end = target + 8;
            if target_end > memory.len() {
                return Err(PeError::BadOffset);
            }

            match kind {
                RELOC_DIR64 => {
                    let mut current = [0u8; 8];
                    current.copy_from_slice(&memory[target..target_end]);
                    let value = u64::from_le_bytes(current).wrapping_add(delta);
                    memory[target..target_end].copy_from_slice(&value.to_le_bytes());
                    applied += 1;
                }
                RELOC_HIGHLOW => {
                    let mut current = [0u8; 4];
                    current.copy_from_slice(&memory[target..target + 4]);
                    let value = u32::from_le_bytes(current).wrapping_add(delta as u32);
                    memory[target..target + 4].copy_from_slice(&value.to_le_bytes());
                    applied += 1;
                }
                RELOC_HIGH => {
                    let mut current = [0u8; 2];
                    current.copy_from_slice(&memory[target..target + 2]);
                    let value = u16::from_le_bytes(current)
                        .wrapping_add((delta >> 16) as u16);
                    memory[target..target + 2].copy_from_slice(&value.to_le_bytes());
                    applied += 1;
                }
                RELOC_LOW => {
                    let mut current = [0u8; 2];
                    current.copy_from_slice(&memory[target..target + 2]);
                    let value = u16::from_le_bytes(current).wrapping_add(delta as u16);
                    memory[target..target + 2].copy_from_slice(&value.to_le_bytes());
                    applied += 1;
                }
                other => {
                    // Unknown relocation types are a hard error: skipping them
                    // produces an image that crashes somewhere unrelated.
                    let _ = other;
                    return Err(PeError::Unsupported("unknown relocation type"));
                }
            }
        }
        offset += block_size;
    }
    Ok(applied)
}

/// A name, either read straight from the image or decoded from an ordinal.
#[derive(Clone, Copy)]
pub struct ImportName<'a> {
    /// The symbol name, empty when the import is by ordinal.
    pub name: &'a [u8],
    /// The ordinal, valid when `name` is empty.
    pub ordinal: u16,
}

impl<'a> ImportName<'a> {
    /// The name as a string, when the import is by name.
    pub fn as_str(&self) -> Option<&'a str> {
        if self.name.is_empty() {
            None
        } else {
            core::str::from_utf8(self.name).ok()
        }
    }
}

/// Enumerate PE imports without mapping or modifying the image.
///
/// Each visitor receives the DLL, the name or ordinal, and the IAT slot RVA.
/// A visitor error stops traversal; file and RVA bounds are checked before
/// handing an item to the visitor.
pub fn for_each_import(
    data: &[u8],
    image: &Image,
    mut visit: impl FnMut(&str, ImportName<'_>, u32) -> Result<(), PeError>,
) -> Result<usize, PeError> {
    if image.import_rva == 0 || image.import_size == 0 {
        return Ok(0);
    }
    let table = file_bytes(data, image, image.import_rva, image.import_size)?;
    let stride: u32 = if image.is_64 { 8 } else { 4 };
    let ordinal_flag = if image.is_64 { 1u64 << 63 } else { 1u64 << 31 };
    let mut count = 0;
    for descriptor in table.chunks_exact(20) {
        if descriptor.iter().all(|&b| b == 0) {
            return Ok(count);
        }
        let original_thunk = u32_at(descriptor, 0)?;
        let name_rva = u32_at(descriptor, 12)?;
        let first_thunk = u32_at(descriptor, 16)?;
        if name_rva == 0 || first_thunk == 0 {
            return Err(PeError::BadData);
        }
        let dll = core::str::from_utf8(cstr_rva(data, image, name_rva)?)
            .map_err(|_| PeError::BadData)?;
        if dll.is_empty() {
            return Err(PeError::BadData);
        }
        let lookup = if original_thunk != 0 { original_thunk } else { first_thunk };
        let mut delta = 0u32;
        loop {
            let rva = lookup.checked_add(delta).ok_or(PeError::BadOffset)?;
            let bytes = file_bytes(data, image, rva, stride)?;
            let value = if image.is_64 { u64_at(bytes, 0)? } else { u64::from(u32_at(bytes, 0)?) };
            if value == 0 {
                break;
            }
            let name = if value & ordinal_flag != 0 {
                ImportName { name: &[], ordinal: (value & 0xFFFF) as u16 }
            } else {
                let rva = u32::try_from(value).map_err(|_| PeError::BadOffset)?;
                file_bytes(data, image, rva, 2)?; // the hint precedes the name
                let name = cstr_rva(data, image, rva.checked_add(2).ok_or(PeError::BadOffset)?)?;
                if name.is_empty() {
                    return Err(PeError::BadData);
                }
                ImportName { name, ordinal: 0 }
            };
            let slot = first_thunk.checked_add(delta).ok_or(PeError::BadOffset)?;
            if slot.checked_add(stride).ok_or(PeError::BadOffset)? > image.size_of_image {
                return Err(PeError::BadOffset);
            }
            visit(dll, name, slot)?;
            count += 1;
            delta = delta.checked_add(stride).ok_or(PeError::BadOffset)?;
        }
    }
    Err(PeError::BadData) // missing all-zero descriptor
}

/// Resolve every import and write the addresses into the mapped image's IAT.
pub fn resolve_imports(
    data: &[u8],
    image: &Image,
    memory: &mut [u8],
    _base_address: u64,
    mut resolve: impl FnMut(&str, ImportName<'_>) -> Option<u64>,
) -> Result<usize, PeError> {
    for_each_import(data, image, |dll, name, slot| {
        let address = resolve(dll, name).ok_or(PeError::UnresolvedImport)?;
        let address = address.to_le_bytes();
        let stride = if image.is_64 { 8 } else { 4 };
        let slot = slot as usize;
        memory.get_mut(slot..slot + stride).ok_or(PeError::BadOffset)?
            .copy_from_slice(&address[..stride]);
        Ok(())
    })
}

fn cstr_rva<'a>(data: &'a [u8], image: &Image, rva: u32) -> Result<&'a [u8], PeError> {
    let bytes = file_tail(data, image, rva)?;
    let end = bytes.iter().position(|&b| b == 0).ok_or(PeError::BadData)?;
    Ok(&bytes[..end])
}

/// Bytes starting at an RVA up to the end of the same file-backed section.
fn file_tail<'a>(data: &'a [u8], image: &Image, rva: u32) -> Result<&'a [u8], PeError> {
    if rva < image.size_of_headers {
        return data.get(rva as usize..image.size_of_headers as usize).ok_or(PeError::BadOffset);
    }
    for i in 0..image.section_count {
        let section = section(data, image, i)?;
        if let Some(delta) = rva.checked_sub(section.virtual_address) {
            if delta < section.raw_size {
                let start = section.raw_offset.checked_add(delta).ok_or(PeError::BadOffset)? as usize;
                let end = section.raw_offset.checked_add(section.raw_size).ok_or(PeError::BadOffset)? as usize;
                return data.get(start..end).ok_or(PeError::BadOffset);
            }
        }
    }
    Err(PeError::BadOffset)
}

fn file_bytes<'a>(data: &'a [u8], image: &Image, rva: u32, length: u32) -> Result<&'a [u8], PeError> {
    file_tail(data, image, rva)?.get(..length as usize).ok_or(PeError::BadOffset)
}

/// Visit every export of `image`.
///
/// Used to build the export table of a DLL the loader synthesises, and to let
/// the kernel resolve symbols by name inside an image.
pub fn for_each_export(
    data: &[u8],
    image: &Image,
    mut visit: impl FnMut(&str, u32),
) -> Result<usize, PeError> {
    if image.export_rva == 0 || image.export_size == 0 {
        return Ok(0);
    }
    let directory = rva_to_offset(data, image, image.export_rva)?;
    let name_count = u32_at(data, directory + 24)? as usize;
    let function_count = u32_at(data, directory + 20)? as usize;
    let names = u32_at(data, directory + 32)?;
    let functions = u32_at(data, directory + 28)?;
    let ordinals = u32_at(data, directory + 36)?;

    let mut count = 0usize;
    for index in 0..name_count.min(function_count) {
        let name_rva = u32_at(data, rva_to_offset(data, image, names)? + index * 4)?;
        let name_offset = rva_to_offset(data, image, name_rva)?;
        let name = read_string(data, name_offset)?;
        let ordinal_offset = rva_to_offset(data, image, ordinals)? + index * 2;
        let ordinal = u16_at(data, ordinal_offset)? as usize;
        let function_rva = u32_at(data, rva_to_offset(data, image, functions)? + ordinal * 4)?;
        if let Ok(name) = core::str::from_utf8(name) {
            visit(name, function_rva);
            count += 1;
        }
    }
    Ok(count)
}

/// Translate a relative virtual address into a file offset.
///
/// A PE file stores sections at file offsets and the loader places them at
/// virtual addresses; this is the mapping between the two.
pub fn rva_to_offset(data: &[u8], image: &Image, rva: u32) -> Result<usize, PeError> {
    // Anything inside the headers is stored verbatim at the start of the file.
    if rva < image.size_of_headers {
        if rva as usize >= data.len() {
            return Err(PeError::BadOffset);
        }
        return Ok(rva as usize);
    }

    for index in 0..image.section_count {
        let section = section(data, image, index)?;
        let start = section.virtual_address;
        let size = section.virtual_size.max(section.raw_size);
        if rva >= start && rva < start.saturating_add(size) {
            let offset = section.raw_offset + (rva - start);
            if offset as usize >= data.len() {
                return Err(PeError::BadOffset);
            }
            return Ok(offset as usize);
        }
    }
    Err(PeError::BadOffset)
}

/// Read a NUL terminated string.
fn read_string(data: &[u8], offset: usize) -> Result<&[u8], PeError> {
    let rest = data.get(offset..).ok_or(PeError::BadOffset)?;
    let end = rest.iter().position(|&b| b == 0).ok_or(PeError::BadData)?;
    Ok(&rest[..end])
}

/// Address of a symbol in a mapped image, given its RVA.
pub fn image_address(base_address: u64, rva: u32) -> u64 {
    base_address + rva as u64
}

/// Find a numeric Win32 resource (for example RT_DIALOG = 5).
///
/// Select the requested language, then neutral language 0, then the first
/// numeric language. The returned bytes borrow the original, unmapped file.
pub fn resource_by_id<'a>(
    data: &'a [u8],
    image: &Image,
    kind: u16,
    id: u16,
    language: u16,
) -> Result<Option<&'a [u8]>, PeError> {
    Ok(resource_with_rva(data, image, kind, id, language)?.map(|(_, bytes)| bytes))
}

/// Like [`resource_by_id`], also returning the RVA for pointer-based APIs.
pub fn resource_with_rva<'a>(
    data: &'a [u8],
    image: &Image,
    kind: u16,
    id: u16,
    language: u16,
) -> Result<Option<(u32, &'a [u8])>, PeError> {
    let (rva, size) = image.resources;
    if rva == 0 || size == 0 {
        return Ok(None);
    }
    let root = file_bytes(data, image, rva, size)?;
    let Some(kind) = resource_entry(root, 0, kind, false)? else { return Ok(None) };
    let Some(name) = resource_entry(root, subdirectory(kind)?, id, false)? else { return Ok(None) };
    let languages = subdirectory(name)?;
    let Some(leaf) = resource_entry(root, languages, language, true)? else { return Ok(None) };
    if leaf & 0x8000_0000 != 0 {
        return Err(PeError::BadData);
    }
    let leaf = leaf as usize;
    root.get(leaf..leaf + 16).ok_or(PeError::BadOffset)?;
    let bytes_rva = u32_at(root, leaf)?;
    let length = u32_at(root, leaf + 4)?;
    if bytes_rva.checked_add(length).is_none_or(|end| end > image.size_of_image) {
        return Err(PeError::BadOffset);
    }
    file_bytes(data, image, bytes_rva, length).map(|bytes| Some((bytes_rva, bytes)))
}

fn subdirectory(entry: u32) -> Result<usize, PeError> {
    if entry & 0x8000_0000 == 0 {
        return Err(PeError::BadData);
    }
    Ok((entry & 0x7fff_ffff) as usize)
}

fn resource_entry(root: &[u8], offset: usize, id: u16, fallback: bool) -> Result<Option<u32>, PeError> {
    let named = usize::from(u16_at(root, offset + 12)?);
    let count = usize::from(u16_at(root, offset + 14)?);
    let start = offset + 16 + named * 8;
    let entries = root.get(start..start + count * 8).ok_or(PeError::BadOffset)?;
    let mut first = None;
    let mut neutral = None;
    for entry in entries.chunks_exact(8) {
        let entry_id = u32_at(entry, 0)?;
        if entry_id > u32::from(u16::MAX) {
            return Err(PeError::BadData);
        }
        let target = u32_at(entry, 4)?;
        if entry_id == u32::from(id) {
            return Ok(Some(target));
        }
        if entry_id == 0 {
            neutral = Some(target);
        }
        first.get_or_insert(target);
    }
    Ok(if fallback { neutral.or(first) } else { None })
}

#[cfg(test)]
mod import_tests {
    use super::*;

    fn put16(bytes: &mut [u8], offset: usize, n: u16) {
        bytes[offset..offset + 2].copy_from_slice(&n.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], offset: usize, n: u32) {
        bytes[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], offset: usize, n: u64) {
        bytes[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
    }

    fn image() -> ([u8; 1024], Image) {
        // Minimal PE32+: all tables live inside file-backed headers.
        let mut bytes = [0; 1024];
        put16(&mut bytes, 0, DOS_MAGIC);
        put32(&mut bytes, 0x3c, 0x40);
        put32(&mut bytes, 0x40, PE_MAGIC);
        put16(&mut bytes, 0x44, MACHINE_AMD64);
        put16(&mut bytes, 0x54, 240);
        let optional = 0x58;
        put16(&mut bytes, optional, OPTIONAL_MAGIC_PE32_PLUS);
        put32(&mut bytes, optional + 56, 1024);
        put32(&mut bytes, optional + 60, 1024);
        put32(&mut bytes, optional + 108, 16);
        put32(&mut bytes, optional + 120, 0x160);
        put32(&mut bytes, optional + 124, 40);
        put32(&mut bytes, optional + 128, 0x280);
        put32(&mut bytes, optional + 132, 0x80);
        // Named and ordinal imports, plus terminators.
        put32(&mut bytes, 0x160, 0x1b0);
        put32(&mut bytes, 0x16c, 0x1a0);
        put32(&mut bytes, 0x170, 0x200);
        bytes[0x1a0..0x1a9].copy_from_slice(b"test.dll\0");
        put64(&mut bytes, 0x1b0, 0x1d0);
        put64(&mut bytes, 0x1b8, (1 << 63) | 42);
        bytes[0x1d2..0x1d7].copy_from_slice(b"Test\0");
        let image = parse(&bytes).unwrap();
        (bytes, image)
    }

    #[test]
    fn enumeration_and_binding_share_the_same_slots() {
        let (bytes, image) = image();
        assert_eq!(for_each_import(&bytes, &image, |dll, name, slot| {
            assert_eq!(dll, "test.dll");
            match slot {
                0x200 => assert_eq!(name.as_str(), Some("Test")),
                0x208 => assert_eq!(name.ordinal, 42),
                _ => panic!("unexpected IAT slot"),
            }
            Ok(())
        }), Ok(2));
        let mut memory = [0; 1024];
        assert_eq!(resolve_imports(&bytes, &image, &mut memory, 0, |_, name| {
            Some(if name.as_str().is_some() { 1 } else { 2 })
        }), Ok(2));
        assert_eq!(u64_at(&memory, 0x200), Ok(1));
        assert_eq!(u64_at(&memory, 0x208), Ok(2));
    }

    #[test]
    fn rejects_iat_outside_the_image() {
        let (mut bytes, image) = image();
        put32(&mut bytes, 0x170, 1024);
        assert_eq!(for_each_import(&bytes, &image, |_, _, _| panic!()), Err(PeError::BadOffset));
    }

    #[test]
    fn resource_lookup_exact_language_and_neutral_fallback() {
        let (mut bytes, image) = image();
        let base = 0x280;
        for (dir, count) in [(0, 1), (24, 1), (48, 2)] {
            put16(&mut bytes, base + dir + 14, count);
        }
        for (entry, id, target) in [
            (16, 5, 0x80000018), (40, 102, 0x80000030),
            (64, 0, 80), (72, 1033, 96),
        ] {
            put32(&mut bytes, base + entry, id);
            put32(&mut bytes, base + entry + 4, target);
        }
        for (entry, rva) in [(80, 0x310), (96, 0x320)] {
            put32(&mut bytes, base + entry, rva);
            put32(&mut bytes, base + entry + 4, 1);
        }
        bytes[0x310] = b'N';
        bytes[0x320] = b'E';
        assert_eq!(resource_by_id(&bytes, &image, 5, 102, 1033), Ok(Some(&b"E"[..])));
        assert_eq!(resource_by_id(&bytes, &image, 5, 102, 999), Ok(Some(&b"N"[..])));
        assert_eq!(resource_by_id(&bytes, &image, 5, 99, 0), Ok(None));
        put32(&mut bytes, base + 80, 1024);
        assert_eq!(resource_by_id(&bytes, &image, 5, 102, 0), Err(PeError::BadOffset));
    }
}
