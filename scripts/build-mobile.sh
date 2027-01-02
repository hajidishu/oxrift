#!/usr/bin/env bash
# Build one mobile SDK per CI job, keeping native toolchain settings target-specific.
set -euo pipefail
mkdir -p dist
export RUSTUP_TOOLCHAIN="${RUST_VERSION:?}"

if [[ $1 == ios ]]; then
    rustup toolchain install "$RUST_VERSION" --profile minimal --target aarch64-apple-ios,aarch64-apple-ios-sim
    export IPHONEOS_DEPLOYMENT_TARGET=13.0
    mkdir -p include
    cp crates/proxy-ffi/oxrift.h include/
    printf 'module Oxrift { header "oxrift.h" export * }\n' > include/module.modulemap
    args=()
    for target in aarch64-apple-ios aarch64-apple-ios-sim; do
        sdk=iphoneos
        if [[ $target == *-sim ]]; then sdk=iphonesimulator; fi
        SDKROOT=$(xcrun --sdk "$sdk" --show-sdk-path)
        export SDKROOT
        cargo rustc --locked --release -p proxy-ffi --lib --crate-type staticlib --target "$target"
        archive="$PWD/target/$target/release/liboxrift_ffi.a"
        # Link a real C caller. Xcode nm cannot read all rustc LLVM metadata.
        arch=arm64-apple-ios13.0
        if [[ $sdk == iphonesimulator ]]; then arch+=-simulator; fi
        printf '#include "oxrift.h"\nint main(void) { return !(oxrift_init() && oxrift_destroy()); }\n' > caller.c
        xcrun --sdk "$sdk" clang -target "$arch" -isysroot "$SDKROOT" -Iinclude caller.c "$archive" \
            -framework Security -framework CoreFoundation -framework SystemConfiguration \
            -framework Foundation -lc++ -lz -liconv -lresolv -o caller
        args+=(-library "$archive" -headers "$PWD/include")
    done
    unset SDKROOT
    xcodebuild -create-xcframework "${args[@]}" -output Oxrift.xcframework
    ditto -c -k --keepParent Oxrift.xcframework dist/Oxrift.xcframework.zip
    exit 0
fi

case "$1" in
    arm64-v8a) target=aarch64-linux-android; triple=$target ;;
    armeabi-v7a) target=armv7-linux-androideabi; triple=armv7a-linux-androideabi ;;
    x86) target=i686-linux-android; triple=$target ;;
    x86_64) target=x86_64-linux-android; triple=$target ;;
    *) exit 2 ;;
esac
rustup toolchain install "$RUST_VERSION" --profile minimal --target "$target"
export ANDROID_NDK_ROOT="${ANDROID_NDK_HOME:?}"
export ANDROID_NDK="$ANDROID_NDK_ROOT"
tools="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64"
key=${target//-/_}
compiler="$tools/bin/${triple}24-clang"
export "CC_$key=$compiler" "CXX_$key=$compiler++" "AR_$key=$tools/bin/llvm-ar"
export "CARGO_TARGET_${key^^}_LINKER=$compiler"
export "CARGO_TARGET_${key^^}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384"
export "BINDGEN_EXTRA_CLANG_ARGS_$key=--target=${triple}24 --sysroot=$tools/sysroot"
cargo build --locked --release -p proxy-ffi --target "$target"
lib="target/$target/release/liboxrift_ffi.so"
"$tools/bin/llvm-nm" -D --defined-only "$lib" > symbols
grep -q ' oxrift_init$' symbols
cp "$lib" "dist/oxrift-ffi-android-$1.so"
