//! Linker configuration for the kernel binary.
//!
//! The kernel is a flat, statically linked image at a fixed physical address,
//! so it needs its own linker script.  Emitting it from `build.rs` (rather than
//! from a global `.cargo/config.toml`) keeps the setting attached to the crate
//! that needs it: the other crates in the workspace are unaffected.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=link/kernel.ld");

    let target = std::env::var("TARGET").unwrap_or_default();
    if target != "x86_64-unknown-none" {
        // Host builds only compile the library; no linker script needed.
        return;
    }

    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = dir.join("link/kernel.ld");
    println!("cargo:rustc-link-arg-bins=-T{}", script.display());
    println!("cargo:rustc-link-arg-bins=-no-pie");
    println!("cargo:rustc-link-arg-bins=--build-id=none");
}
