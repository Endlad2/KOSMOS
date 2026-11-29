# syntax=docker/dockerfile:1
#
# The KOSMOS build image.
#
# Everything KOSMOS needs to build, boot and test itself, in one image, so that
# "it works on my machine" stops being a question.  The image is deliberately
# boring: a slim Debian, the packages Debian ships, and a Rust toolchain from
# rustup.  Nothing is built from source here, because a build image that takes an
# hour to make is a build image nobody rebuilds.
#
# What is in it, and why:
#
#   rustup + three targets   x86_64-unknown-none    the kernel
#                            x86_64-unknown-uefi    the UEFI loader
#                            x86_64-pc-windows-gnu  the Win32 programs and DLLs
#   gcc-mingw-w64-x86-64     the linker and import libraries for the last one
#   fasm                     the BIOS boot sector and the 16 bit stage 2
#   mtools, dosfstools       writing FAT32 volumes without mounting them
#   binutils                 objcopy, for turning the kernel into a raw binary
#   qemu-system-x86, ovmf    booting the result, on both firmware paths
#   python3                  the build tool and the tools in tools/
#
# The build runs as the invoking user (see `kosmos_build.py`), so the toolchain
# directories are made world writable: a container that leaves root-owned files in
# the source tree is a container that breaks the next build.

FROM debian:bookworm-slim

# The Rust release the image is built around.  Pinned rather than "stable":
# a build image that changes under you is worse than one that is old, and this
# one is rebuilt weekly by the workflow in .github/workflows/docker.yml.
ARG RUST_VERSION=1.100.0

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      xz-utils \
      git \
      build-essential \
      binutils \
      mtools \
      dosfstools \
      qemu-system-x86 \
      ovmf \
      gcc-mingw-w64-x86-64 \
      python3 \
      fasm \
 && rm -rf /var/lib/apt/lists/*

# Rust, with the three targets KOSMOS builds for.  `minimal` because rustdoc and
# clippy are not needed to build, and every megabyte here is paid for on every
# pull.
ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    PATH=/opt/cargo/bin:$PATH

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rustup target add \
      x86_64-unknown-none \
      x86_64-unknown-uefi \
      x86_64-pc-windows-gnu \
 && chmod -R a+rwX /opt/rustup /opt/cargo

# The build runs as whatever user invoked it, so it needs somewhere to write that
# is not the source tree.
ENV HOME=/tmp \
    CARGO_TARGET_DIR=/tmp/cargo-target

WORKDIR /src

# Nothing is copied in: the source is mounted.  The image is a toolchain, and a
# toolchain that contains a snapshot of the code it builds is a toolchain that
# lies about what it built.
CMD ["python3", "kosmos_build.py", "doctor"]
