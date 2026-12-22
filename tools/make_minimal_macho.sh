#!/bin/sh
# Regenerates the committed Mach-O fixtures from tools/make_minimal_macho.c
# with the system clang:
#
#   minimal.dylib     thin shared library for the host architecture
#   minimal_univ.dylib fat (universal) dylib: arm64 + x86_64
#   minimal_exec      thin executable (exercises LC_MAIN entry mapping)
set -eu

DIR="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$DIR/tools/make_minimal_macho.c"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

clang -dynamiclib -o "$DIR/tests/fixtures/minimal.dylib" "$SRC"

clang -arch arm64 -dynamiclib -o "$TMP/arm64.dylib" "$SRC"
clang -arch x86_64 -dynamiclib -o "$TMP/x86_64.dylib" "$SRC"
lipo -create "$TMP/arm64.dylib" "$TMP/x86_64.dylib" \
    -output "$DIR/tests/fixtures/minimal_univ.dylib"

clang -DMACHO_EXEC_MAIN -o "$DIR/tests/fixtures/minimal_exec" "$SRC"

echo "wrote tests/fixtures/minimal.dylib, minimal_univ.dylib, minimal_exec"