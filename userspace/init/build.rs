//! Linker configuration for the flat user image.
//!
//! The user program is a flat binary at a fixed address, so it needs its own
//! linker script; emitting it here keeps the setting attached to the crate.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=link.ld");

    let target = std::env::var("TARGET").unwrap_or_default();
    if target != "x86_64-unknown-none" {
        return;
    }

    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = dir.join("link.ld");
    println!("cargo:rustc-link-arg-bins=-T{}", script.display());
    println!("cargo:rustc-link-arg-bins=-no-pie");
    println!("cargo:rustc-link-arg-bins=--build-id=none");
}
