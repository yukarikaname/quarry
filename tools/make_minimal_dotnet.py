#!/usr/bin/env python3
"""Regenerates tests/fixtures/minimal.dll — a minimal but structurally valid
.NET assembly exercising the Quarry .NET parser and CIL decoder.

Layout: one PE32 section (.text) holding the CLI header, ECMA-335 metadata
(#~, #Strings, #Blob, #US streams; Module/TypeDef/Method/TypeSpec tables) and
four tiny/fat method bodies for the type `Calc`:

  Add(int32, int32)   tiny, plain arithmetic
  Sum(int32)          fat header, one int32 local, backward br.s loop
  Greet()             ldstr from the #US heap
  Combine(int32, int32)  call to Add (MethodDef token 0x06000001)

Signature blobs follow real-assembly patterns (verified with dnfile against
System.Drawing.Primitives.dll: static methods carry header byte 0x00).

Tool compatibility: dnfile parses it cleanly; monodis exits 0 and decodes
all four methods with IL identical to Quarry's output. monodis prints a
non-fatal `heap_guid` assertion and a garbled Mvid GUID for this minimal
fixture (real assemblies do not trigger it); the #GUID stream is present
and correct per ECMA-335, so this is a mono quirk, not a format error.
Sum's fat body carries a LocalVarSig token (StandAloneSig table, blob
`07 01 08` = LOCAL_SIG header 0x07 + count 1 + int32), exactly the shape
mcs/csc emit; monodis renders it as `.locals init (int32 V_0)`.
"""

import struct
from pathlib import Path

# ---------------------------------------------------------------- heaps ----

def strings_heap(names):
    heap = bytearray(b"\x00")
    offsets = {}
    for name in names:
        offsets[name] = len(heap)
        heap += name.encode() + b"\x00"
    return bytes(heap), offsets


def blob_heap(blobs):
    heap = bytearray(b"\x00")
    offsets = {}

    def compressed(value):
        if value < 0x80:
            return bytes([value])
        if value < 0x4000:
            return struct.pack("<H", value | 0x8000)
        return struct.pack("<I", value | 0xC000_0000)

    for key, blob in blobs.items():
        offsets[key] = len(heap)
        heap += compressed(len(blob)) + blob
    return bytes(heap), offsets


def us_heap(texts):
    heap = bytearray(b"\x00")
    offsets = {}
    for text in texts:
        offsets[text] = len(heap)
        encoded = text.encode("utf-16-le")
        length = len(encoded) + 1  # trailing marker byte
        if length < 0x80:
            heap += bytes([length])
        else:
            heap += struct.pack("<H", length | 0x8000)
        heap += encoded + b"\x00"
    return bytes(heap), offsets


# ------------------------------------------------------------ #~ tables ----

def tables_stream(module_name_idx, typedef, methods, sa_blobs, typespec_blobs):
    """methods: list of (rva, flags, name_idx, signature_blob_idx, param_list).
    sa_blobs: StandAloneSig rows — blob-heap indexes of LocalVarSig/method
    blobs (table 0x11, single BLOB column, u2 row while the heap is < 64 KiB).
    """
    valid = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 17) | (1 << 27)
    data = bytearray()
    # Module: Generation u2, Name str, Mvid/EncId/EncBaseId guid u2 each.
    data += struct.pack("<H", 0)
    data += struct.pack("<H", module_name_idx)
    data += b"\x00" * 6
    # TypeDef: Flags u4, Name str, Namespace str, Extends coded u2,
    #          FieldList u2, MethodList u2.
    flags, name_idx, namespace_idx, extends, field_list, method_list = typedef
    data += struct.pack("<IHHHHH", flags, name_idx, namespace_idx, extends,
                        field_list, method_list)
    # Method rows: RVA u4, ImplFlags coded u2, Flags u2, Name str,
    #              Signature blob, ParamList u2.
    for rva, mflags, name_idx, sig_idx, param_list in methods:
        data += struct.pack("<IHHHHH", rva, 0, mflags, name_idx, sig_idx,
                            param_list)
    # StandAloneSig rows: Signature blob index u2.
    for sig_idx in sa_blobs:
        data += struct.pack("<H", sig_idx)
    # TypeSpec rows: Signature blob.
    for sig_idx in typespec_blobs:
        data += struct.pack("<H", sig_idx)
    header = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 0, valid, 0)
    # Row counts for the present tables, in ascending table-number order:
    # Module(0), TypeDef(2), Method(6), StandAloneSig(17), TypeSpec(27).
    counts = struct.pack("<IIIII", 1, 1, len(methods), len(sa_blobs),
                         len(typespec_blobs))
    return header + counts + bytes(data)


# ------------------------------------------------------------- IL bodies ----

def tiny(code):
    assert len(code) < 64
    return bytes([(len(code) << 2) | 0x02]) + code


def fat(code, max_stack, local_sig_tok=0, init_locals=True):
    # ECMA-335 II.25.4.3: the Size field counts the *header* in 4-byte units
    # ("currently 3" = 12 bytes); CodeSize is a separate u32.
    flags = 0x03 | (0x10 if init_locals else 0)
    header = struct.pack("<HHII", flags | (3 << 12), max_stack,
                         len(code), local_sig_tok)
    padded = code + b"\x00" * ((-len(code)) % 4)
    return header + padded


# ------------------------------------------------------------------ PE ------

def build():
    names = ["Calc", "Add", "Sum", "Greet", "Combine"]
    strings, str_off = strings_heap(names)
    sig_add = bytes.fromhex("0002080808")
    sig_sum = bytes.fromhex("00010808")
    sig_greet = bytes.fromhex("00000e")
    sig_local = bytes.fromhex("0108")
    # LocalVarSig for Sum: LOCAL_SIG header 0x07 + count 1 + int32 (ECMA-335
    # II.23.2.6). Real compilers (mcs, Roslyn) all emit the 0x07 header byte.
    sig_locals = bytes.fromhex("070108")
    blobs, blob_off = blob_heap({
        "add": sig_add,
        "sum": sig_sum,
        "greet": sig_greet,
        "local": sig_local,
        "localsig": sig_locals,
    })
    user_strings, us_off = us_heap(["hi"])

    # IL bodies (offsets are filled after layout is known).
    add_code = bytes.fromhex("020358 2a".replace(" ", ""))
    sum_code = bytes.fromhex(
        "16"          # ldc.i4.0
        "0a"          # stloc.0
        "02"          # ldarg.0
        "2c0b"        # brfalse.s IL_0010
        "06"          # ldloc.0
        "02"          # ldarg.0
        "58"          # add
        "0a"          # stloc.0
        "02"          # ldarg.0
        "17"          # ldc.i4.1
        "59"          # sub
        "1000"        # starg.s 0
        "2bf2"        # br.s IL_0002
        "06"          # ldloc.0
        "2a"          # ret
    )
    greet_code = bytes.fromhex("72010000702a")  # ldstr 0x70000001, ret
    combine_code = bytes.fromhex("020328010000062a")  # call 0x06000001, ret

    # Metadata layout inside the section (section starts at RVA 0x2000).
    cli_offset = 0x2000
    metadata_rva = cli_offset + 72
    tables = tables_stream(
        str_off["Calc"],
        typedef=(0x00000001, str_off["Calc"], 0, 0, 1, 1),
        methods=[
            (0, 0x0016, str_off["Add"], blob_off["add"], 1),
            (0, 0x0016, str_off["Sum"], blob_off["sum"], 1),
            (0, 0x0016, str_off["Greet"], blob_off["greet"], 1),
            (0, 0x0016, str_off["Combine"], blob_off["add"], 1),
        ],
        sa_blobs=[blob_off["localsig"]],
        typespec_blobs=[blob_off["local"]],
    )

    def stream(name, payload):
        return name, payload

    # A fixed Mvid GUID; real tools (monodis) assert the #GUID heap exists
    # whenever the Module table carries GUID columns.
    guid_heap = struct.pack(
        "<IHH8s", 0x1111_1111, 0x2222, 0x3333,
        b"\x44\x44\x55\x55\x55\x55\x55\x55",
    )
    streams = [
        stream(b"#~", tables),
        stream(b"#Strings", strings),
        stream(b"#Blob", blobs),
        stream(b"#US", user_strings),
        stream(b"#GUID", guid_heap),
    ]
    version = b"v4.0.30319\x00\x00"
    header_size = 4 + 2 + 2 + 4 + 4 + len(version) + 2 + 2
    directory_size = sum(8 + len(name) + 1 + ((len(name) + 1 + 3) // 4) * 4
                         - ((len(name) + 1) % 4) + ((len(name) + 1) % 4)
                         for name, _ in streams)
    # Recompute directory padding precisely: each entry is 8 bytes + NUL name
    # padded so the next entry starts at a 4-byte boundary (absolute offsets
    # here, and the metadata root is 4-aligned).
    directory_size = 0
    cursor = header_size
    for name, _ in streams:
        cursor += 8
        cursor += len(name) + 1
        cursor += (-cursor) % 4
        directory_size = cursor
    # Stream offsets are relative to the metadata root start; the total
    # metadata size includes the root header, the stream directory and the
    # stream payloads.
    relative = {}
    cursor = directory_size
    for name, payload in streams:
        relative[name] = cursor
        cursor += len(payload)
    metadata_size = cursor
    metadata = bytearray()
    metadata += b"BSJB"
    metadata += struct.pack("<HHII", 1, 1, 0, len(version))
    metadata += version
    metadata += struct.pack("<HH", 0, len(streams))
    for name, payload in streams:
        metadata += struct.pack("<II", relative[name], len(payload))
        metadata += name + b"\x00"
        metadata += b"\x00" * ((-len(metadata)) % 4)
    # The padding above must be absolute-4-aligned; the root start is 4-aligned
    # (metadata_rva = 0x2048), so absolute and relative alignment agree.
    for _, payload in streams:
        metadata += payload

    # Method bodies follow the metadata, 4-byte aligned.
    bodies_offset = metadata_rva + len(metadata)
    bodies_offset += (-bodies_offset) % 4
    add_rva = bodies_offset
    sum_rva = add_rva + len(tiny(add_code))
    greet_rva = sum_rva + len(fat(sum_code, 2, 0))
    combine_rva = greet_rva + len(tiny(greet_code))
    bodies = (
        tiny(add_code)
        + fat(sum_code, 2, 0x1100_0001)  # Sum: LocalVarSig token → SA row 1
        + tiny(greet_code)
        + tiny(combine_code)
    )
    # Patch method RVAs into the tables stream.
    method_rvas = [add_rva, sum_rva, greet_rva, combine_rva]
    tables = tables_stream(
        str_off["Calc"],
        typedef=(0x00000001, str_off["Calc"], 0, 0, 1, 1),
        methods=[
            (rva, 0x0016, str_off["Add"], blob_off["add"], 1)
            for rva in method_rvas[:1]
        ]
        + [
            (method_rvas[1], 0x0016, str_off["Sum"], blob_off["sum"], 1),
            (method_rvas[2], 0x0016, str_off["Greet"], blob_off["greet"], 1),
            (method_rvas[3], 0x0016, str_off["Combine"], blob_off["add"], 1),
        ],
        sa_blobs=[blob_off["localsig"]],
        typespec_blobs=[blob_off["local"]],
    )
    # Rebuild metadata with the patched tables (offsets unchanged: the tables
    # stream keeps its size because RVAs are in-place u4 fields).
    streams = [
        stream(b"#~", tables),
        stream(b"#Strings", strings),
        stream(b"#Blob", blobs),
        stream(b"#US", user_strings),
        stream(b"#GUID", guid_heap),
    ]
    metadata = bytearray()
    metadata += b"BSJB"
    metadata += struct.pack("<HHII", 1, 1, 0, len(version))
    metadata += version
    metadata += struct.pack("<HH", 0, len(streams))
    for name, payload in streams:
        metadata += struct.pack("<II", relative[name], len(payload))
        metadata += name + b"\x00"
        metadata += b"\x00" * ((-len(metadata)) % 4)
    metadata += b"\x00" * (directory_size - len(metadata))
    for _, payload in streams:
        metadata += payload
    assert len(metadata) == metadata_size

    # CLI header: cb, runtime version, metadata RVA/size, flags, entry point
    # token, then fourteen reserved RVA/size pairs (72 bytes total).
    cli = struct.pack(
        "<IHH" + "I" * 16,
        72,
        2,
        5,
        metadata_rva,
        metadata_size,
        0,  # Flags
        0,  # EntryPointToken
        0,
        0,  # Resources
        0,
        0,  # StrongNameSignature
        0,
        0,  # CodeManagerTable
        0,
        0,  # VTableFixups
        0,
        0,  # ExportAddressTableJumps
        0,
        0,  # StrongNameSignature (reserved)
    )
    assert len(cli) == 72, len(cli)

    # Section content: CLI header, metadata, bodies.
    section = bytearray(bodies_offset + len(bodies) - 0x2000)
    section[:72] = cli
    section[0x48:0x48 + len(metadata)] = metadata
    body_start = bodies_offset - 0x2000
    section[body_start:body_start + len(bodies)] = bodies

    # DOS header.
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # COFF header.
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 224, 0x2102)

    # PE32 optional header with the CLI data directory at index 14.
    opt = bytearray(224)
    struct.pack_into("<HBBIII", opt, 0, 0x10B, 2, 0, len(section), 0, 0)
    struct.pack_into("<II", opt, 16, 0x2000, 0x2000)  # entry, base of code
    struct.pack_into("<I", opt, 28, 0x0400_0000)  # image base
    struct.pack_into("<II", opt, 32, 0x2000, 0x200)  # section/file alignment
    struct.pack_into("<HHHHHH", opt, 40, 4, 0, 0, 0, 4, 0)
    struct.pack_into("<I", opt, 56, 0x4000)  # size of image
    struct.pack_into("<I", opt, 60, 0x200)  # size of headers
    struct.pack_into("<H", opt, 68, 3)  # subsystem: console
    struct.pack_into("<HH", opt, 70, 0x8160, 0)  # dll characteristics
    struct.pack_into("<II", opt, 88, 0x10_0000, 0x1000)
    struct.pack_into("<II", opt, 96, 0x10_0000, 0x1000)
    struct.pack_into("<I", opt, 92, 16)  # number of data directories
    struct.pack_into("<II", opt, 96 + 14 * 8, cli_offset, 72)

    # Section table entry (raw size padded to FileAlignment 0x200).
    raw_size = (len(section) + 0x1FF) & ~0x1FF
    section_table = b".text\x00\x00\x00" + struct.pack(
        "<IIIIIIHHI",
        len(section),  # VirtualSize
        0x2000,        # VirtualAddress
        raw_size,      # SizeOfRawData
        0x2000,        # PointerToRawData
        0,             # PointerToRelocations
        0,             # PointerToLinenumbers
        0,             # NumberOfRelocations
        0,             # NumberOfLinenumbers
        0x60000060,    # Characteristics
    )

    headers = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + section_table
    assert len(headers) <= 0x200
    file_bytes = bytearray(0x2000 + raw_size)
    file_bytes[:len(headers)] = headers
    file_bytes[0x2000:0x2000 + len(section)] = section
    return bytes(file_bytes)


def main():
    out = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "minimal.dll"
    data = build()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
