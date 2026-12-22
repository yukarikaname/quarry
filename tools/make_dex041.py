#!/usr/bin/env python3
"""Build version 041 DEX container fixtures from a code-free 035 source.

A 041 container packs several logical DEX files into one physical file. Each
logical header is 0x78 bytes (the 0x70-byte standard header plus
`container_size` and `header_offset`); `file_size` becomes the logical size so
a reader can stride from one header to the next, and every section offset is
absolute into the container.

We take a small interface DEX (no method bodies, so there are no code_item
internals to rebase) and lay it out twice:

  iface041.dex — one logical DEX (header at offset 0).
  multi041.dex — two logical DEXes, the second at header_offset = file_size_0,
                 which exercises the loader's stride walk and header
                 normalisation for later entries.

Source: tests/fixtures/iface035.dex (a d8-compiled `public interface Iface`).
"""
import struct
import sys
from pathlib import Path

HS = 0x70  # standard header size
HS41 = 0x78  # 041 logical header size
SHIFT = HS41 - HS  # data moves right by 8 inside one logical DEX


def build_logical(orig: bytes, base: int) -> bytearray:
    """One logical DEX whose absolute offsets are `orig_offset + base`."""

    def u32(o):
        return struct.unpack_from("<I", orig, o)[0]

    out = bytearray()
    out += orig[0:HS]
    out += b"\x00" * 8  # container_size + header_offset, patched by caller
    out += orig[HS:]  # data region; orig[X] lands at out[X + SHIFT]

    out[0:8] = b"dex\n041\0"
    total = len(out)
    struct.pack_into("<I", out, 0x20, total)  # file_size (logical)
    struct.pack_into("<I", out, 0x24, HS41)  # header_size
    struct.pack_into("<I", out, 0x34, u32(0x34) + base)  # map_off
    # Section offsets are absolute; 0 stays 0 (empty section).
    for field in (0x3C, 0x44, 0x4C, 0x54, 0x5C, 0x64):
        v = u32(field)
        struct.pack_into("<I", out, field, v + base if v else 0)
    struct.pack_into("<I", out, 0x68, 0)  # data_size unused in 041
    struct.pack_into("<I", out, 0x6C, 0)  # data_off unused in 041

    # Positions inside `out` use +SHIFT (its data region is orig+8); the offset
    # values written there use `base` (this logical DEX's place in the
    # container).
    def shift_values(off_field, count, stride, within):
        b = u32(off_field)
        if not b:
            return
        for i in range(count):
            e = b + i * stride + within + SHIFT
            v = struct.unpack_from("<I", out, e)[0]
            if v:
                struct.pack_into("<I", out, e, v + base)

    shift_values(0x3C, u32(0x38), 4, 0)  # string_ids[]
    shift_values(0x4C, u32(0x48), 12, 8)  # proto_ids.parameters_off
    cd = u32(0x64)
    if cd:
        for i in range(u32(0x60)):
            e = cd + i * 32 + SHIFT
            for w in (12, 20, 24, 28):  # interfaces/annotations/class_data/static
                v = struct.unpack_from("<I", out, e + w)[0]
                if v:
                    struct.pack_into("<I", out, e + w, v + base)
    mo = u32(0x34)
    for i in range(struct.unpack_from("<H", out, mo + SHIFT)[0]):
        e = mo + SHIFT + 4 + i * 12 + 8
        v = struct.unpack_from("<I", out, e)[0]
        if v:
            struct.pack_into("<I", out, e, v + base)
    return out


def main():
    fixtures = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
    src = sys.argv[1] if len(sys.argv) > 1 else str(fixtures / "iface035.dex")
    orig = Path(src).read_bytes()
    assert orig[:4] == b"dex\n", "source is not a DEX"
    assert orig[4:7] != b"041", "source is already a 041 container"

    single = build_logical(orig, SHIFT)
    (fixtures / "iface041.dex").write_bytes(bytes(single))

    l0 = build_logical(orig, SHIFT)
    fs0 = len(l0)
    l1 = build_logical(orig, fs0 + SHIFT)
    container = bytearray(l0) + bytearray(l1)
    total = len(container)
    struct.pack_into("<I", container, 0x70, total)  # L0 container_size
    struct.pack_into("<I", container, 0x74, 0)  # L0 header_offset
    struct.pack_into("<I", container, fs0 + 0x20, len(l1))  # L1 file_size
    struct.pack_into("<I", container, fs0 + 0x70, total)  # L1 container_size
    struct.pack_into("<I", container, fs0 + 0x74, fs0)  # L1 header_offset
    (fixtures / "multi041.dex").write_bytes(bytes(container))

    print(
        f"wrote iface041.dex ({len(single)} bytes) and "
        f"multi041.dex ({total} bytes; L1 header_offset={fs0})"
    )


if __name__ == "__main__":
    main()