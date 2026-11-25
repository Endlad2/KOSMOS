//! Linker configuration for the BIOS stage 2 binary.
//!
//! Only the BIOS stage 2 is a flat image at a fixed address; the UEFI loader is
//! a normal PE/COFF application produced for `x86_64-unknown-uefi`, so the
//! script is applied only when building for the bare metal target.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=link/stage2-bios.ld");

    let target = std::env::var("TARGET").unwrap_or_default();
    if target != "x86_64-unknown-none" {
        return;
    }

    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = dir.join("link/stage2-bios.ld");
    println!("cargo:rustc-link-arg-bins=-T{}", script.display());
    println!("cargo:rustc-link-arg-bins=-no-pie");
    println!("cargo:rustc-link-arg-bins=--build-id=none");
}
