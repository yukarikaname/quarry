#!/usr/bin/env python3
"""Build a tiny valid DEX with three methods, one string and one call."""
import hashlib
import struct
import zlib
import zipfile
from pathlib import Path

STRINGS = ["LExample;", "<init>", "foo", "bar", "V", "hello", "Ljava/lang/String;"]
NO_INDEX = 0xFFFFFFFF


def uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def align(data, alignment=4):
    while len(data) % alignment:
        data.append(0)


def build():
    data = bytearray(112)
    string_ids = len(data)
    data.extend(b"\0" * (4 * len(STRINGS)))
    type_ids = len(data)
    for string_idx in [0, 4, 6]:
        data.extend(struct.pack("<I", string_idx))
    proto_ids = len(data)
    data.extend(struct.pack("<III", 4, 1, 0))
    field_ids = len(data)  # empty
    method_ids = len(data)
    for name_idx in [1, 2, 3]:
        data.extend(struct.pack("<HHI", 0, 0, name_idx))
    class_defs = len(data)
    class_data = len(data) + 32
    data.extend(struct.pack("<IIIIIIII", 0, 1, NO_INDEX, 0, NO_INDEX, 0, class_data, 0))
    data.extend(bytes([0, 0, 3, 0]))

    # class_data has three direct methods. Code offsets are filled below.
    init_code = class_data + 18
    foo_code = init_code + 18
    bar_code = foo_code + 28
    data.extend(bytes([0]))
    data.extend(uleb(0x10001))
    data.extend(uleb(init_code))
    data.extend(bytes([1, 1]))
    data.extend(uleb(foo_code))
    data.extend(bytes([1, 1]))
    data.extend(uleb(bar_code))
    assert len(data) == init_code, (len(data), init_code, class_data)

    # <init>()V: return-void
    data.extend(struct.pack("<HHHHII", 1, 1, 0, 0, 0, 1))
    data.extend(struct.pack("<H", 0x000E))
    align(data)
    assert len(data) == foo_code, (len(data), foo_code, init_code)

    # foo()V: const-string v0, "hello"; invoke-static {}, LExample;->bar()V; return-void
    data.extend(struct.pack("<HHHHII", 1, 1, 0, 0, 0, 6))
    data.extend(struct.pack("<HHHHH", 0x001A, 5, 0x0071, 2, 0))
    data.extend(struct.pack("<H", 0x000E))
    assert len(data) == bar_code, (len(data), bar_code, foo_code)

    # bar()V: return-void
    data.extend(struct.pack("<HHHHII", 1, 1, 0, 0, 0, 1))
    data.extend(struct.pack("<H", 0x000E))

    string_data = len(data)
    string_offsets = []
    for value in STRINGS:
        string_offsets.append(len(data))
        encoded = value.encode("utf-8")
        data.extend(uleb(len(value)))
        data.extend(encoded)
        data.append(0)
    for i, offset in enumerate(string_offsets):
        struct.pack_into("<I", data, string_ids + i * 4, offset)

    align(data)
    map_off = len(data)
    entries = [
        (0x0000, 1, 0),
        (0x0001, len(STRINGS), string_ids),
        (0x0002, 3, type_ids),
        (0x0003, 1, proto_ids),
        (0x0004, 0, field_ids),
        (0x0005, 3, method_ids),
        (0x0006, 1, class_defs),
        (0x2000, 1, class_data),
        (0x2001, 3, init_code),
        (0x2002, len(STRINGS), string_data),
    ]
    data.extend(struct.pack("<I", len(entries)))
    for kind, size, offset in entries:
        data.extend(struct.pack("<HHII", kind, 0, size, offset))

    file_size = len(data)
    struct.pack_into("<I", data, 32, file_size)
    struct.pack_into("<I", data, 36, 112)
    struct.pack_into("<I", data, 40, 0x12345678)
    struct.pack_into("<II", data, 44, 0, 0)
    struct.pack_into("<I", data, 52, map_off)
    struct.pack_into("<II", data, 56, len(STRINGS), string_ids)
    struct.pack_into("<II", data, 64, 3, type_ids)
    struct.pack_into("<II", data, 72, 1, proto_ids)
    struct.pack_into("<II", data, 80, 0, field_ids)
    struct.pack_into("<II", data, 88, 3, method_ids)
    struct.pack_into("<II", data, 96, 1, class_defs)
    struct.pack_into("<II", data, 104, file_size - class_data, class_data)
    data[:8] = b"dex\n035\0"
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]) & 0xFFFFFFFF)
    return bytes(data)


if __name__ == "__main__":
    output = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "minimal.dex"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(build())
    archive = output.parent / "minimal.apk"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("classes.dex", build())
    print(f"wrote {output} ({output.stat().st_size} bytes) and {archive} ({archive.stat().st_size} bytes)")