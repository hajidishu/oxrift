#!/usr/bin/env bash
# Configure target tools for Cargo, CMake and bindgen on an amd64 Actions runner.
set -euo pipefail

case "$TARGET" in
    armv7-*) triple=arm-linux-gnueabihf; emulator=qemu-arm
        bootlin=armv7-eabihf
        sha=9147bafae4aa272321a3c6440d04d83b7e23411b2d344f875541d84c4444ba9b ;;
    i686-*) triple=i686-linux-gnu; emulator=qemu-i386
        bootlin=x86-i686
        sha=72f5e80c6d5b47eac20d63634b56d49600600230bbb33c621f83250a9d6b3cb4 ;;
    riscv64gc-*) triple=riscv64-linux-gnu; emulator=qemu-riscv64
        bootlin=riscv64-lp64d
        sha=747286a6aec5def762a68491a884195a3a415352c76f70140e36eac48c77b73c ;;
    *) exit 2 ;;
esac

packages=(qemu-user libclang-dev)
if [[ $TARGET == *-gnu* ]]; then
    packages+=("gcc-$triple" "g++-$triple")
    prefix=$triple
    sysroot=/usr/$triple
    clang="--target=$triple -isystem $sysroot/include"
else
    # RISC-V musl defaults to dynamic linking. Use Rust's bundled CRT, libc and libunwind.
    if [[ $TARGET == riscv64gc-* ]]; then
        echo 'CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS=-C target-feature=+crt-static -C link-self-contained=yes' >> "$GITHUB_ENV"
    fi
    archive="$bootlin--musl--stable-2026.08-1.tar.xz"
    root="$RUNNER_TEMP/musl"
    mkdir -p "$root"
    curl -fsSL --retry 3 "https://toolchains.bootlin.com/downloads/releases/toolchains/$bootlin/tarballs/$archive" -o "$root/$archive"
    echo "$sha  $root/$archive" | sha256sum -c -
    tar -xJf "$root/$archive" --strip-components=1 -C "$root"
    "$root/relocate-sdk.sh"
    compilers=("$root"/bin/*-buildroot-*-gcc)
    prefix=${compilers[0]%-gcc}
    sysroot=$("$prefix-gcc" -print-sysroot)
    clang="--target=${triple/gnu/musl} --sysroot=$sysroot -isystem $sysroot/usr/include"
fi
sudo apt-get update
sudo apt-get install -y "${packages[@]}"
key=${TARGET//-/_}
cat >> "$GITHUB_ENV" <<ENV
CC_$key=$prefix-gcc
CXX_$key=$prefix-g++
AR_$key=$prefix-ar
CARGO_TARGET_${key^^}_LINKER=$prefix-gcc
BINDGEN_EXTRA_CLANG_ARGS_$key=$clang
CROSS_EMULATOR=$emulator
CROSS_SYSROOT=$sysroot
ENV
