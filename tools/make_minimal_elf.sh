#!/bin/sh
# Regenerates tests/fixtures/minimal.so (ELF64 aarch64) and
# tests/fixtures/minimal32.so (ELF32 arm) from tools/make_minimal_elf.c
# with the Android NDK clang. Override the NDK root with $NDK if yours
# lives elsewhere; the prebuilt directory name follows the host arch.
set -eu

NDK="${NDK:-$HOME/Library/Android/sdk/ndk/29.0.14206865}"
DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$DIR/tools/make_minimal_elf.c"

if [ -d "$NDK/toolchains/llvm/prebuilt/darwin-x86_64" ]; then
    PREBUILT=darwin-x86_64
elif [ -d "$NDK/toolchains/llvm/prebuilt/darwin-arm64" ]; then
    PREBUILT=darwin-arm64
else
    echo "no NDK llvm prebuilt under $NDK" >&2
    exit 1
fi
CLANG="$NDK/toolchains/llvm/prebuilt/$PREBUILT/bin/clang"

"$CLANG" --target=aarch64-linux-android21 -shared -fPIC \
    -Wl,-soname,minimal.so \
    -o "$DIR/tests/fixtures/minimal.so" "$SRC"
"$CLANG" --target=armv7a-linux-androideabi21 -shared -fPIC \
    -Wl,-soname,minimal32.so \
    -o "$DIR/tests/fixtures/minimal32.so" "$SRC"

echo "wrote tests/fixtures/minimal.so and tests/fixtures/minimal32.so"