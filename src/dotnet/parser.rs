//! .NET assembly parser: PE/COFF headers, the CLI header, ECMA-335 metadata
//! streams and tables, plus RVA mapping for method bodies.
//!
//! Tables are parsed into a generic cell store (`Vec<Vec<Cell>>`) driven by a
//! static column matrix, so every present table is skipped or decoded
//! correctly regardless of whether a typed accessor exists for it. Column
//! layouts and coded-index targets follow ECMA-335 II.22/II.24 and were
//! cross-checked against the `dnfile` reference implementation.

use crate::error::{QuarryError, Result, err};

#[derive(Debug)]
pub struct Section {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_pointer: u32,
    pub raw_size: u32,
}

/// One metadata cell. Indices are stored as the raw values found in the file:
/// simple indices are 1-based row numbers, coded indices keep their tag in the
/// low bits (`Coded(kind, tag, index)` where `index` is the value above the
/// tag bits).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cell {
    U1(u8),
    U2(u16),
    U4(u32),
    I4(i32),
    R4(f32),
    R8(f64),
    Str(u32),
    Guid(u32),
    Blob(u32),
    Simple(u8, u32),
    Coded(u8, u8, u32),
}

#[derive(Debug)]
pub struct Table {
    pub rows: Vec<Vec<Cell>>,
}

/// Raw input bytes retained alongside the parsed assembly so decode paths
/// can reach method bodies without re-reading the file.
#[derive(Debug)]
pub struct DotnetInput {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AssemblyInfo {
    pub name: String,
    pub version: String,
    pub culture: String,
}

/// One decoded entry of the #US user-string heap.
#[derive(Debug, Clone)]
pub struct UserString {
    /// Heap offset of the entry's compressed length prefix — the value
    /// `ldstr` metadata tokens (0x70xxxxxx) carry.
    pub offset: u32,
    pub value: String,
}

/// Decode one #US entry's bytes. The stored length includes the trailing
/// marker byte, which is stripped before UTF-16LE decoding; surrogate pairs
/// decode properly and invalid units become U+FFFD.
fn decode_user_string(item: &[u8]) -> String {
    let text_end = item.len().saturating_sub(1);
    let utf16 = &item[..text_end];
    let mut units = Vec::with_capacity(utf16.len() / 2);
    for chunk in utf16.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&units)
}

#[derive(Debug)]
pub struct MethodBody<'a> {
    pub max_stack: u16,
    pub code: &'a [u8],
}

pub struct DotnetAssembly {
    pub machine: u16,
    pub pe32_plus: bool,
    pub runtime_version: String,
    pub module_name: String,
    pub module_mvid: Option<String>,
    pub assembly: Option<AssemblyInfo>,
    strings: Vec<u8>,
    blobs: Vec<u8>,
    guid_heap: Vec<u8>,
    user_strings: Vec<u8>,
    string_index_size: usize,
    guid_index_size: usize,
    blob_index_size: usize,
    pub row_counts: Vec<u32>,
    pub tables: Vec<Option<Table>>,
    sections: Vec<Section>,
}

/// Column kind codes used by the static table matrix below.
const C_U1: u8 = 0;
const C_U2: u8 = 1;
const C_U4: u8 = 2;
const C_I4: u8 = 3;
const C_R4: u8 = 4;
const C_R8: u8 = 5;
const C_STR: u8 = 6;
const C_GUID: u8 = 7;
const C_BLOB: u8 = 8;
const C_SIMPLE: u8 = 9; // operand: target table number
const C_CODED: u8 = 10; // operand: coded index kind

/// `(name, kind, operand)` for one table column.
type ColumnSpec = (&'static str, u8, u8);

/// `(table number, columns)`; tables absent from this matrix are rejected
/// explicitly.
const TABLE_MATRIX: &[(u8, &[ColumnSpec])] = &[
    (
        0x00,
        &[
            ("Generation", C_U2, 0),
            ("Name", C_STR, 0),
            ("Mvid", C_GUID, 0),
            ("EncId", C_GUID, 0),
            ("EncBaseId", C_GUID, 0),
        ],
    ),
    (
        0x01,
        &[
            ("ResolutionScope", C_CODED, 10),
            ("Name", C_STR, 0),
            ("Namespace", C_STR, 0),
        ],
    ),
    (
        0x02,
        &[
            ("Flags", C_U4, 0),
            ("Name", C_STR, 0),
            ("Namespace", C_STR, 0),
            ("Extends", C_CODED, 0),
            ("FieldList", C_SIMPLE, 4),
            ("MethodList", C_SIMPLE, 6),
        ],
    ),
    (0x03, &[("Field", C_SIMPLE, 4)]),
    (
        0x04,
        &[
            ("Flags", C_U2, 0),
            ("Name", C_STR, 0),
            ("Signature", C_BLOB, 0),
        ],
    ),
    (0x05, &[("Method", C_SIMPLE, 6)]),
    (
        0x06,
        &[
            ("Rva", C_U4, 0),
            ("ImplFlags", C_CODED, 8),
            ("Flags", C_U2, 0),
            ("Name", C_STR, 0),
            ("Signature", C_BLOB, 0),
            ("ParamList", C_SIMPLE, 8),
        ],
    ),
    (0x07, &[("Param", C_SIMPLE, 8)]),
    (
        0x08,
        &[
            ("Flags", C_U2, 0),
            ("Sequence", C_U2, 0),
            ("Name", C_STR, 0),
        ],
    ),
    (0x09, &[("Class", C_SIMPLE, 2), ("Interface", C_CODED, 0)]),
    (
        0x0A,
        &[
            ("Class", C_CODED, 4),
            ("Name", C_STR, 0),
            ("Signature", C_BLOB, 0),
        ],
    ),
    (
        0x0B,
        &[
            ("Type", C_U1, 0),
            ("Padding", C_U1, 0),
            ("Parent", C_CODED, 1),
            ("Value", C_BLOB, 0),
        ],
    ),
    (
        0x0C,
        &[
            ("Parent", C_CODED, 12),
            ("Type", C_CODED, 9),
            ("Value", C_BLOB, 0),
        ],
    ),
    (0x0D, &[("Parent", C_CODED, 2), ("NativeType", C_BLOB, 0)]),
    (
        0x0E,
        &[
            ("Action", C_U2, 0),
            ("Parent", C_CODED, 3),
            ("PermissionSet", C_BLOB, 0),
        ],
    ),
    (
        0x0F,
        &[
            ("PackingSize", C_U2, 0),
            ("ClassSize", C_U4, 0),
            ("Parent", C_SIMPLE, 2),
        ],
    ),
    (0x10, &[("Offset", C_U4, 0), ("Field", C_SIMPLE, 4)]),
    (0x11, &[("Signature", C_BLOB, 0)]),
    (
        0x12,
        &[("Parent", C_SIMPLE, 2), ("EventList", C_SIMPLE, 20)],
    ),
    (0x13, &[("Event", C_SIMPLE, 20)]),
    (
        0x14,
        &[
            ("Flags", C_U2, 0),
            ("Name", C_STR, 0),
            ("EventType", C_CODED, 0),
        ],
    ),
    (
        0x15,
        &[("Parent", C_SIMPLE, 2), ("PropertyList", C_SIMPLE, 23)],
    ),
    (0x16, &[("Property", C_SIMPLE, 23)]),
    (
        0x17,
        &[("Flags", C_U2, 0), ("Name", C_STR, 0), ("Type", C_BLOB, 0)],
    ),
    (
        0x18,
        &[
            ("Semantics", C_U2, 0),
            ("Method", C_SIMPLE, 6),
            ("Association", C_CODED, 5),
        ],
    ),
    (
        0x19,
        &[
            ("Class", C_SIMPLE, 2),
            ("MethodBody", C_CODED, 6),
            ("MethodDeclaration", C_CODED, 6),
        ],
    ),
    (0x1A, &[("Name", C_STR, 0)]),
    (0x1B, &[("Signature", C_BLOB, 0)]),
    (
        0x1C,
        &[
            ("MappingFlags", C_U2, 0),
            ("MemberForwarded", C_CODED, 7),
            ("ImportName", C_STR, 0),
            ("ImportScope", C_SIMPLE, 0),
        ],
    ),
    (0x1D, &[("Rva", C_U4, 0), ("Field", C_SIMPLE, 4)]),
    (0x1E, &[("Token", C_U4, 0), ("FuncCode", C_U4, 0)]),
    (0x1F, &[("Token", C_U4, 0)]),
    (
        0x20,
        &[
            ("HashAlgId", C_U4, 0),
            ("MajorVersion", C_U2, 0),
            ("MinorVersion", C_U2, 0),
            ("BuildNumber", C_U2, 0),
            ("RevisionNumber", C_U2, 0),
            ("Flags", C_U4, 0),
            ("PublicKey", C_BLOB, 0),
            ("Name", C_STR, 0),
            ("Culture", C_STR, 0),
        ],
    ),
    (0x21, &[("Processor", C_U4, 0)]),
    (
        0x22,
        &[
            ("OSPlatformId", C_U4, 0),
            ("OSMajorVersion", C_U4, 0),
            ("OSMinorVersion", C_U4, 0),
        ],
    ),
    (
        0x23,
        &[
            ("MajorVersion", C_U2, 0),
            ("MinorVersion", C_U2, 0),
            ("BuildNumber", C_U2, 0),
            ("RevisionNumber", C_U2, 0),
            ("Flags", C_U4, 0),
            ("PublicKeyOrToken", C_BLOB, 0),
            ("Name", C_STR, 0),
            ("Culture", C_STR, 0),
            ("HashValue", C_BLOB, 0),
        ],
    ),
    (
        0x24,
        &[("Processor", C_U4, 0), ("AssemblyRef", C_SIMPLE, 35)],
    ),
    (
        0x25,
        &[
            ("OSPlatformId", C_U4, 0),
            ("OSMajorVersion", C_U4, 0),
            ("OSMinorVersion", C_U4, 0),
            ("AssemblyRef", C_SIMPLE, 35),
        ],
    ),
    (
        0x26,
        &[
            ("Flags", C_U4, 0),
            ("Name", C_STR, 0),
            ("HashValue", C_BLOB, 0),
        ],
    ),
    (
        0x27,
        &[
            ("Flags", C_U4, 0),
            ("TypeDefId", C_U4, 0),
            ("Name", C_STR, 0),
            ("Namespace", C_STR, 0),
            ("Implementation", C_CODED, 8),
        ],
    ),
    (
        0x28,
        &[
            ("Offset", C_U4, 0),
            ("Flags", C_U4, 0),
            ("Name", C_STR, 0),
            ("Implementation", C_CODED, 8),
        ],
    ),
    (
        0x29,
        &[
            ("NestedClass", C_SIMPLE, 2),
            ("EnclosingClass", C_SIMPLE, 2),
        ],
    ),
    (
        0x2A,
        &[
            ("Number", C_U2, 0),
            ("Flags", C_U2, 0),
            ("Owner", C_CODED, 11),
            ("Name", C_STR, 0),
        ],
    ),
    (
        0x2B,
        &[
            ("Method", C_CODED, 6),
            ("InstantiationSignature", C_BLOB, 0),
        ],
    ),
    (0x2C, &[("Owner", C_SIMPLE, 42), ("Constraint", C_CODED, 0)]),
];

/// Coded index kinds: `(tag_bits, target tables)`.
const CODED_KINDS: &[(u8, &[u8])] = &[
    /* 0 TypeDefOrRef */ (2, &[2, 1, 27]),
    /* 1 HasConstant */ (2, &[4, 8, 23]),
    /* 2 HasFieldMarshal */ (1, &[4, 8]),
    /* 3 HasDeclSecurity */ (2, &[2, 6, 32]),
    /* 4 MemberRefParent */ (3, &[2, 1, 26, 6, 27]),
    /* 5 HasSemantics */ (1, &[20, 23]),
    /* 6 MethodDefOrRef */ (1, &[6, 10]),
    /* 7 MemberForwarded */ (1, &[4, 6]),
    /* 8 Implementation */ (2, &[38, 35, 39]),
    /* 9 CustomAttributeType */ (3, &[0, 0, 6, 10, 0]),
    /* 10 ResolutionScope */ (2, &[0, 26, 35, 1]),
    /* 11 TypeOrMethodDef */ (1, &[2, 6]),
    /* 12 HasCustomAttribute */
    (
        5,
        &[
            6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44,
        ],
    ),
];

/// Cheap format probe: MZ header plus a non-zero CLI data directory. Used by
/// dataset detection without paying for a full metadata parse.
pub fn looks_like_dotnet(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || bytes[..2] != *b"MZ" {
        return false;
    }
    let Ok(e_lfanew) = read_u32(bytes, 0x3C) else {
        return false;
    };
    let e_lfanew = e_lfanew as usize;
    if e_lfanew + 0x118 > bytes.len() || bytes[e_lfanew..e_lfanew + 4] != *b"PE\0\0" {
        return false;
    }
    let optional = e_lfanew + 24;
    let Ok(magic) = read_u16(bytes, optional) else {
        return false;
    };
    let directories = optional + if magic == 0x020B { 112 } else { 96 };
    match read_u32(bytes, directories + 14 * 8) {
        Ok(cli_rva) => cli_rva != 0,
        Err(_) => false,
    }
}

impl DotnetAssembly {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 0x40 || bytes[..2] != *b"MZ" {
            return err("input is not a PE file (missing MZ header)");
        }
        let e_lfanew = read_u32(bytes, 0x3C)? as usize;
        if e_lfanew + 24 > bytes.len() || bytes[e_lfanew..e_lfanew + 4] != *b"PE\0\0" {
            return err("input is not a PE file (missing PE signature)");
        }
        let coff = e_lfanew + 4;
        let machine = read_u16(bytes, coff)?;
        let section_count = read_u16(bytes, coff + 2)? as usize;
        let size_of_optional = read_u16(bytes, coff + 16)? as usize;
        let optional = coff + 20;
        if optional + size_of_optional > bytes.len() {
            return err("PE optional header extends beyond the file");
        }
        let magic = read_u16(bytes, optional)?;
        let pe32_plus = magic == 0x020B;
        if magic != 0x020B && magic != 0x010B {
            return err(format!("unsupported PE optional header magic {magic:#x}"));
        }
        let data_directories = optional + if pe32_plus { 112 } else { 96 };
        let cli_rva = read_u32(bytes, data_directories + 14 * 8)?;
        if cli_rva == 0 {
            return err("PE file has no CLI header data directory (not a .NET assembly)");
        }
        let sections_start = optional + size_of_optional;
        let mut sections = Vec::new();
        for index in 0..section_count {
            let start = sections_start + index * 40;
            if start + 40 > bytes.len() {
                return err("PE section table extends beyond the file");
            }
            sections.push(Section {
                virtual_address: read_u32(bytes, start + 12)?,
                virtual_size: read_u32(bytes, start + 8)?,
                raw_pointer: read_u32(bytes, start + 20)?,
                raw_size: read_u32(bytes, start + 16)?,
            });
        }
        let cli_offset = rva_to_offset(&sections, cli_rva)?;
        let metadata_rva = read_u32(bytes, cli_offset + 8)?;
        let metadata_size = read_u32(bytes, cli_offset + 12)?;
        if metadata_rva == 0 {
            return err("CLI header has no metadata directory");
        }
        let metadata_offset = rva_to_offset(&sections, metadata_rva)?;
        if metadata_offset + metadata_size as usize > bytes.len() {
            return err("metadata extends beyond the file");
        }
        let heaps = parse_metadata_root(bytes, metadata_offset)?;
        let mut assembly = DotnetAssembly {
            machine,
            pe32_plus,
            runtime_version: heaps.runtime_version,
            module_name: String::new(),
            module_mvid: None,
            assembly: None,
            strings: heaps.strings,
            blobs: heaps.blobs,
            guid_heap: heaps.guid_heap,
            user_strings: heaps.user_strings,
            string_index_size: 2,
            guid_index_size: 2,
            blob_index_size: 2,
            row_counts: vec![0; 64],
            tables: (0..64).map(|_| None).collect(),
            sections,
        };
        assembly.parse_tables(bytes, metadata_offset)?;
        assembly.fill_module_and_assembly();
        Ok(assembly)
    }

    fn parse_tables(&mut self, bytes: &[u8], metadata_offset: usize) -> Result<()> {
        // Stream headers were consumed by parse_metadata_root; re-walk them to
        // find the #~ stream, which carries the table header and data.
        let root = metadata_offset;
        if read_u32(bytes, root)? != 0x424A_5342 {
            return err("metadata root signature is not BSJB (0x424A5342)");
        }
        let version_length = read_u32(bytes, root + 12)? as usize;
        let mut cursor = root + 16 + version_length;
        let _flags = read_u16(bytes, cursor)?;
        cursor += 2;
        let stream_count = read_u16(bytes, cursor)? as usize;
        cursor += 2;
        let mut tilde: Option<(usize, usize)> = None;
        for _ in 0..stream_count {
            let offset = read_u32(bytes, cursor)? as usize;
            let size = read_u32(bytes, cursor + 4)? as usize;
            cursor += 8;
            let end = bytes[cursor..]
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| QuarryError("metadata stream name is not NUL-terminated".into()))?;
            let name = &bytes[cursor..cursor + end];
            cursor += end + 1;
            cursor += (4 - (cursor % 4)) % 4;
            if name == b"#~" || name == b"#-" {
                tilde = Some((root + offset, size));
            }
        }
        let (tilde_offset, _tilde_size) =
            tilde.ok_or_else(|| QuarryError("metadata has no table stream (#~)".into()))?;

        // #~ header: Reserved(4) Major(1) Minor(1) HeapFlags(1) Reserved(1)
        // Valid(8) Sorted(8).
        let heap_flags = bytes[tilde_offset + 6];
        let valid = read_u64(bytes, tilde_offset + 8)?;
        let mut cursor = tilde_offset + 24;
        let mut present = Vec::new();
        for number in 0..64u8 {
            if valid >> number & 1 == 1 {
                let count = read_u32(bytes, cursor)?;
                self.row_counts[number as usize] = count;
                present.push((number, count));
                cursor += 4;
            }
        }
        self.string_index_size = if heap_flags & 1 != 0 { 4 } else { 2 };
        self.guid_index_size = if heap_flags & 2 != 0 { 4 } else { 2 };
        self.blob_index_size = if heap_flags & 4 != 0 { 4 } else { 2 };

        for (number, count) in present {
            let (_, columns) = TABLE_MATRIX
                .iter()
                .find(|(table, _)| *table == number)
                .ok_or_else(|| {
                    QuarryError(format!("metadata table 0x{number:02X} is not supported"))
                })?;
            let row_sizes: Vec<usize> = columns
                .iter()
                .map(|(_, kind, operand)| self.column_size(*kind, *operand, number))
                .collect();
            let row_size: usize = row_sizes.iter().sum();
            let mut rows = Vec::new();
            for _ in 0..count {
                if cursor + row_size > bytes.len() {
                    return err(format!(
                        "table 0x{number:02X} row extends beyond the metadata"
                    ));
                }
                let mut row = Vec::with_capacity(columns.len());
                for ((_, kind, operand), size) in columns.iter().zip(row_sizes.iter()) {
                    row.push(self.read_cell(bytes, cursor, *kind, *operand, *size)?);
                    cursor += size;
                }
                rows.push(row);
            }
            self.tables[number as usize] = Some(Table { rows });
        }
        Ok(())
    }

    fn column_size(&self, kind: u8, operand: u8, _table: u8) -> usize {
        match kind {
            C_U1 => 1,
            C_U2 => 2,
            C_U4 | C_I4 | C_R4 => 4,
            C_R8 => 8,
            C_STR => self.string_index_size,
            C_GUID => self.guid_index_size,
            C_BLOB => self.blob_index_size,
            C_SIMPLE => {
                let rows = self.row_counts[operand as usize];
                if rows > 0xFFFF { 4 } else { 2 }
            }
            C_CODED => {
                let (tag_bits, targets) = CODED_KINDS
                    .get(operand as usize)
                    .unwrap_or_else(|| panic!("coded index kind {operand} is declared"));
                let max_rows = targets
                    .iter()
                    .map(|table| self.row_counts[*table as usize])
                    .max()
                    .unwrap_or(0);
                // A 2-byte coded index addresses (row << tag_bits) | tag, so
                // it covers rows up to 2^(16 - tag_bits); 4 bytes are only
                // needed beyond that. (Verified against mono's System.Core,
                // where TypeSpec=1391 still uses 2-byte TypeDefOrRef.)
                let two_byte_limit = 1u64 << (16 - tag_bits);
                if u64::from(max_rows) > two_byte_limit {
                    4
                } else {
                    2
                }
            }
            other => panic!("column kind {other} is invalid"),
        }
    }

    fn read_cell(
        &self,
        bytes: &[u8],
        offset: usize,
        kind: u8,
        operand: u8,
        size: usize,
    ) -> Result<Cell> {
        Ok(match kind {
            C_U1 => Cell::U1(bytes[offset]),
            C_U2 => Cell::U2(read_u16(bytes, offset)?),
            C_U4 => Cell::U4(read_u32(bytes, offset)?),
            C_I4 => Cell::I4(read_u32(bytes, offset)? as i32),
            C_R4 => Cell::R4(f32::from_bits(read_u32(bytes, offset)?)),
            C_R8 => Cell::R8(f64::from_bits(read_u64(bytes, offset)?)),
            C_STR => Cell::Str(self.read_index(bytes, offset, size)?),
            C_GUID => Cell::Guid(self.read_index(bytes, offset, size)?),
            C_BLOB => Cell::Blob(self.read_index(bytes, offset, size)?),
            C_SIMPLE => Cell::Simple(operand, self.read_index(bytes, offset, size)?),
            C_CODED => {
                let raw = self.read_index(bytes, offset, size)?;
                let (tag_bits, _) = CODED_KINDS[operand as usize];
                let tag = (raw & ((1 << tag_bits) - 1)) as u8;
                Cell::Coded(operand, tag, raw >> tag_bits)
            }
            other => return err(format!("column kind {other} is invalid")),
        })
    }

    fn read_index(&self, bytes: &[u8], offset: usize, size: usize) -> Result<u32> {
        Ok(match size {
            2 => read_u16(bytes, offset)? as u32,
            4 => read_u32(bytes, offset)?,
            other => return err(format!("unexpected index size {other}")),
        })
    }

    fn fill_module_and_assembly(&mut self) {
        // Extract raw cell values first; heap lookups borrow `self`.
        let (name_index, mvid_index) = if let Some(cells) = self.table(0x00).first() {
            (
                match cells.get(1) {
                    Some(Cell::Str(index)) => Some(*index),
                    _ => None,
                },
                match cells.get(2) {
                    Some(Cell::Guid(index)) => Some(*index),
                    _ => None,
                },
            )
        } else {
            (None, None)
        };
        if let Some(index) = name_index {
            self.module_name = self.string(index).map(str::to_owned).unwrap_or_default();
        }
        if let Some(index) = mvid_index {
            self.module_mvid = self.guid(index);
        }

        let assembly_cells = self.table(0x20).first().map(|cells| {
            (
                match cells.get(1) {
                    Some(Cell::U2(value)) => *value,
                    _ => 0,
                },
                match cells.get(2) {
                    Some(Cell::U2(value)) => *value,
                    _ => 0,
                },
                match cells.get(3) {
                    Some(Cell::U2(value)) => *value,
                    _ => 0,
                },
                match cells.get(4) {
                    Some(Cell::U2(value)) => *value,
                    _ => 0,
                },
                match cells.get(7) {
                    Some(Cell::Str(index)) => self.string(*index).unwrap_or_default().to_owned(),
                    _ => String::new(),
                },
                match cells.get(8) {
                    Some(Cell::Str(index)) => self.string(*index).unwrap_or_default().to_owned(),
                    _ => String::new(),
                },
            )
        });
        if let Some((major, minor, build, revision, name, culture)) = assembly_cells {
            self.assembly = Some(AssemblyInfo {
                name,
                version: format!("{major}.{minor}.{build}.{revision}"),
                culture,
            });
        }
    }

    pub fn table(&self, number: u8) -> &[Vec<Cell>] {
        self.tables
            .get(number as usize)
            .and_then(|table| table.as_ref())
            .map_or(&[], |table| table.rows.as_slice())
    }

    /// NUL-terminated string from the #Strings heap.
    pub fn string(&self, index: u32) -> Result<&str> {
        let index = index as usize;
        if index >= self.strings.len() {
            return err(format!("string index {index} is out of range"));
        }
        let end = self.strings[index..]
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| QuarryError("string is not NUL-terminated".into()))?;
        std::str::from_utf8(&self.strings[index..index + end])
            .map_err(|e| QuarryError(format!("string is not valid UTF-8: {e}")))
    }

    /// Length-prefixed blob from the #Blob heap.
    pub fn blob(&self, index: u32) -> Result<&[u8]> {
        let mut cursor = index as usize;
        if cursor >= self.blobs.len() {
            return err(format!("blob index {index} is out of range"));
        }
        let length = compressed_u32(&self.blobs, &mut cursor)?;
        let end = cursor + length as usize;
        if end > self.blobs.len() {
            return err("blob extends beyond the heap");
        }
        Ok(&self.blobs[cursor..end])
    }

    /// Formatted GUID from the optional #GUID heap (16-byte items).
    pub fn guid(&self, index: u32) -> Option<String> {
        let start = index as usize;
        if start + 16 > self.guid_heap.len() {
            return None;
        }
        let item = &self.guid_heap[start..start + 16];
        Some(format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u32::from_le_bytes(item[0..4].try_into().unwrap()),
            u16::from_le_bytes(item[4..6].try_into().unwrap()),
            u16::from_le_bytes(item[6..8].try_into().unwrap()),
            item[8],
            item[9],
            item[10],
            item[11],
            item[12],
            item[13],
            item[14],
            item[15],
        ))
    }

    pub fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        rva_to_offset(&self.sections, rva)
    }

    /// Parse the tiny or fat method body at the given 0-based Method row.
    /// `bytes` is the original file buffer, because bodies live at file
    /// offsets reached through the section table.
    pub fn method_body<'bytes>(
        &self,
        bytes: &'bytes [u8],
        method_row: usize,
    ) -> Result<MethodBody<'bytes>> {
        let cells = self
            .table(0x06)
            .get(method_row)
            .ok_or_else(|| QuarryError(format!("method row {method_row} does not exist")))?;
        let rva = match cells.first() {
            Some(Cell::U4(value)) => *value,
            _ => return err(format!("method row {method_row} has no RVA")),
        };
        if rva == 0 {
            return err(format!(
                "method row {method_row} has no body (abstract or P/Invoke)"
            ));
        }
        let offset = self.rva_to_offset(rva)?;
        let first = *bytes
            .get(offset)
            .ok_or_else(|| QuarryError(format!("method body at {offset:#x} is out of range")))?;
        match first & 0x03 {
            0x02 => {
                let size = (first >> 2) as usize;
                let end = offset + 1 + size;
                let code = bytes.get(offset + 1..end).ok_or_else(|| {
                    QuarryError("tiny method body extends beyond the file".into())
                })?;
                Ok(MethodBody { max_stack: 8, code })
            }
            0x03 => {
                // ECMA-335 II.25.4.3: the first u16 holds flags in its low
                // 12 bits (FatFormat 0x3, MoreSects 0x8, InitLocals 0x10) and
                // the header size in 4-byte units in its high 4 bits.
                let flags_and_size = read_u16(bytes, offset)?;
                let flags = flags_and_size & 0x0FFF;
                let header_size = (flags_and_size >> 12) as usize * 4;
                if flags & 0x3 != 0x3 || header_size < 12 {
                    return err(format!(
                        "fat method body at {offset:#x} has inconsistent flags {flags:#x}"
                    ));
                }
                let max_stack = read_u16(bytes, offset + 2)?;
                let code_size = read_u32(bytes, offset + 4)? as usize;
                if offset + header_size + code_size > bytes.len() {
                    return err(format!(
                        "fat method body at {offset:#x} (header {header_size}, code {code_size}) does not fit the file"
                    ));
                }
                let code = &bytes[offset + header_size..offset + header_size + code_size];
                Ok(MethodBody { max_stack, code })
            }
            other => err(format!("unsupported method body format bits {other:#x}")),
        }
    }

    /// Code size in bytes of the method body at `rva`, without copying the
    /// body itself.
    pub fn method_code_size(&self, bytes: &[u8], rva: u32) -> Result<usize> {
        let offset = self.rva_to_offset(rva)?;
        let first = *bytes
            .get(offset)
            .ok_or_else(|| QuarryError(format!("method body at {offset:#x} is out of range")))?;
        match first & 0x03 {
            0x02 => Ok((first >> 2) as usize),
            0x03 => {
                let flags_and_size = read_u16(bytes, offset)?;
                let header_size = (flags_and_size >> 12) as usize * 4;
                if header_size < 12 {
                    return err("fat method header is inconsistent");
                }
                read_u32(bytes, offset + 4).map(|size| size as usize)
            }
            other => err(format!("unsupported method body format bits {other:#x}")),
        }
    }

    /// Local variable signature token of the method body at `rva`, or 0 when
    /// the method has none. Tiny bodies never carry locals; fat bodies store
    /// the token (a StandAloneSig reference) at header offset 8.
    pub fn method_local_sig_tok(&self, bytes: &[u8], rva: u32) -> Result<u32> {
        let offset = self.rva_to_offset(rva)?;
        let first = *bytes
            .get(offset)
            .ok_or_else(|| QuarryError(format!("method body at {offset:#x} is out of range")))?;
        match first & 0x03 {
            0x02 => Ok(0),
            0x03 => {
                let flags_and_size = read_u16(bytes, offset)?;
                let header_size = (flags_and_size >> 12) as usize * 4;
                if header_size < 12 {
                    return err("fat method header is inconsistent");
                }
                read_u32(bytes, offset + 8)
            }
            other => err(format!("unsupported method body format bits {other:#x}")),
        }
    }

    /// TypeDef row owning a 0-based Method row, via MethodList ranges.
    pub fn method_owner(&self, method_row: usize) -> Option<usize> {
        self.list_owner(0x02, 5, method_row)
    }

    /// TypeDef row owning a 0-based Field row, via FieldList ranges.
    pub fn field_owner(&self, field_row: usize) -> Option<usize> {
        self.list_owner(0x02, 4, field_row)
    }

    fn list_owner(&self, list_table: u8, list_column: usize, row: usize) -> Option<usize> {
        let typedefs = self.table(list_table);
        let target = row as u32 + 1; // list columns are 1-based starts
        let (mut low, mut high) = (0usize, typedefs.len());
        while low < high {
            let mid = (low + high) / 2;
            let start = match typedefs[mid].get(list_column) {
                Some(Cell::Simple(_, value)) => *value,
                _ => 0,
            };
            if start <= target {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        low.checked_sub(1)
    }

    /// Decode a user string from the #US heap at a metadata-token offset.
    pub fn user_string(&self, offset: u32) -> Result<String> {
        let mut cursor = offset as usize;
        if cursor >= self.user_strings.len() {
            return err(format!("user string offset {offset} is out of range"));
        }
        let length = compressed_u32(&self.user_strings, &mut cursor)? as usize;
        if length == 0 || cursor + length > self.user_strings.len() {
            return err("user string length is invalid");
        }
        Ok(decode_user_string(
            &self.user_strings[cursor..cursor + length],
        ))
    }

    /// Walk the #US heap in order and decode every string entry. Offset 0 is
    /// the mandated empty sentinel and is skipped; a zero length prefix
    /// mid-heap ends the walk (padding), while an entry running past the
    /// heap end is an explicit error. Each `offset` is the heap offset of
    /// the entry's compressed length prefix — the value `ldstr` tokens
    /// (0x70xxxxxx) carry.
    pub fn user_strings(&self) -> Result<Vec<UserString>> {
        let heap = &self.user_strings;
        let mut out = Vec::new();
        let mut cursor = 1usize;
        while cursor < heap.len() {
            let mut pos = cursor;
            let length = compressed_u32(heap, &mut pos)? as usize;
            if length == 0 {
                break;
            }
            let end = pos
                .checked_add(length)
                .ok_or_else(|| QuarryError("user string length overflows".into()))?;
            if end > heap.len() {
                return err(format!(
                    "user string at offset {cursor} runs past the end of the #US heap"
                ));
            }
            out.push(UserString {
                offset: cursor as u32,
                value: decode_user_string(&heap[pos..end]),
            });
            cursor = end;
        }
        Ok(out)
    }

    /// TypeDef namespace/name pair for a 0-based TypeDef row.
    pub fn typedef_name(&self, row: usize) -> (String, String) {
        let cells = match self.table(0x02).get(row) {
            Some(cells) => cells,
            None => return (String::new(), String::new()),
        };
        let name = cells
            .get(1)
            .and_then(|cell| match cell {
                Cell::Str(index) => self.string(*index).ok(),
                _ => None,
            })
            .map(str::to_owned)
            .unwrap_or_default();
        let namespace = cells
            .get(2)
            .and_then(|cell| match cell {
                Cell::Str(index) => self.string(*index).ok(),
                _ => None,
            })
            .map(str::to_owned)
            .unwrap_or_default();
        (namespace, name)
    }
}

/// The metadata root plus the heaps decoded from it.
struct MetadataHeaps {
    runtime_version: String,
    strings: Vec<u8>,
    blobs: Vec<u8>,
    guid_heap: Vec<u8>,
    user_strings: Vec<u8>,
}

/// Parse the metadata root and the string/blob/guid/user-string heaps.
fn parse_metadata_root(bytes: &[u8], root: usize) -> Result<MetadataHeaps> {
    if read_u32(bytes, root)? != 0x424A_5342 {
        return err("metadata root signature is not BSJB (0x424A5342)");
    }
    let major = read_u16(bytes, root + 4)?;
    let minor = read_u16(bytes, root + 6)?;
    let version_length = read_u32(bytes, root + 12)? as usize;
    if root + 16 + version_length > bytes.len() {
        return err("metadata version string extends beyond the file");
    }
    let version = String::from_utf8_lossy(&bytes[root + 16..root + 16 + version_length])
        .trim_end_matches('\0')
        .to_owned();
    let runtime_version = if version.is_empty() {
        format!("v{major}.{minor}")
    } else {
        version
    };

    let mut cursor = root + 16 + version_length;
    let _flags = read_u16(bytes, cursor)?;
    cursor += 2;
    let stream_count = read_u16(bytes, cursor)? as usize;
    cursor += 2;
    let mut strings = Vec::new();
    let mut blobs = Vec::new();
    let mut guid_heap = Vec::new();
    let mut user_strings = Vec::new();
    for _ in 0..stream_count {
        let offset = read_u32(bytes, cursor)? as usize;
        let size = read_u32(bytes, cursor + 4)? as usize;
        cursor += 8;
        let end = bytes[cursor..]
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| QuarryError("metadata stream name is not NUL-terminated".into()))?;
        let name = &bytes[cursor..cursor + end];
        cursor += end + 1;
        cursor += (4 - (cursor % 4)) % 4;
        let start = root + offset;
        if start + size > bytes.len() {
            return err("metadata stream extends beyond the file");
        }
        match name {
            b"#Strings" | b"#SJ" => strings = bytes[start..start + size].to_vec(),
            b"#Blob" => blobs = bytes[start..start + size].to_vec(),
            b"#GUID" => guid_heap = bytes[start..start + size].to_vec(),
            b"#US" => user_strings = bytes[start..start + size].to_vec(),
            _ => {}
        }
    }
    Ok(MetadataHeaps {
        runtime_version,
        strings,
        blobs,
        guid_heap,
        user_strings,
    })
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Result<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if section.virtual_address <= rva && rva < section.virtual_address + span {
            return Ok(section.raw_pointer as usize + (rva - section.virtual_address) as usize);
        }
    }
    err(format!("RVA {rva:#x} is not mapped by any section"))
}

/// ECMA-335 II.23.2 compressed unsigned integer.
///
/// The marker bits live in the FIRST byte on disk: `00xxxxxx` is a one-byte
/// value, `10xxxxxx yyyyyyyy` a two-byte value (`xxxxxx` are the top six
/// bits), and `11xxxxxx` a four-byte value. Verified against real signature
/// blobs: a TypeDefOrRef value of 132 is stored as `80 84`, not `84 80`.
pub fn compressed_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32> {
    if *cursor >= bytes.len() {
        return err("compressed integer extends beyond the buffer");
    }
    let first = bytes[*cursor];
    if first & 0x80 == 0 {
        *cursor += 1;
        return Ok(u32::from(first));
    }
    if first & 0x40 == 0 {
        if *cursor + 2 > bytes.len() {
            return err("two-byte compressed integer is truncated");
        }
        let value = (u32::from(first & 0x3F) << 8) | u32::from(bytes[*cursor + 1]);
        *cursor += 2;
        return Ok(value);
    }
    if *cursor + 4 > bytes.len() {
        return err("four-byte compressed integer is truncated");
    }
    let value = (u32::from(first & 0x1F) << 24)
        | (u32::from(bytes[*cursor + 1]) << 16)
        | (u32::from(bytes[*cursor + 2]) << 8)
        | u32::from(bytes[*cursor + 3]);
    *cursor += 4;
    Ok(value)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    if offset + 2 > bytes.len() {
        return err(format!("read at {offset:#x} extends beyond the file"));
    }
    Ok(u16::from_le_bytes([bytes[offset], bytes[offset + 1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    if offset + 4 > bytes.len() {
        return err(format!("read at {offset:#x} extends beyond the file"));
    }
    Ok(u32::from_le_bytes(
        bytes[offset..offset + 4].try_into().unwrap(),
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    if offset + 8 > bytes.len() {
        return err(format!("read at {offset:#x} extends beyond the file"));
    }
    let mut buffer = [0u8; 8];
    buffer.copy_from_slice(&bytes[offset..offset + 8]);
    Ok(u64::from_le_bytes(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_compressed_integers() {
        let cases: &[(&[u8], u32)] = &[
            (&[0x00], 0),
            (&[0x7F], 127),
            // Two-byte form: marker + top six bits live in the FIRST byte.
            // 132 = (33 << 2) | 0 — the TypeDefOrRef value for a row-33
            // TypeDef, observed as `80 84` in real signature blobs.
            (&[0x80, 0x84], 132),
            (&[0x81, 0x2C], 300),
            (&[0xBF, 0xFF], 0x3FFF),
            // Four-byte form.
            (&[0xC0, 0x01, 0x00, 0x00], 0x0001_0000),
            (&[0xDF, 0xFF, 0xFF, 0xFF], 0x1FFF_FFFF),
        ];
        for (bytes, expected) in cases {
            let mut cursor = 0usize;
            let value = compressed_u32(bytes, &mut cursor).unwrap_or_else(|e| {
                panic!("{bytes:02x?} must decode: {e}");
            });
            assert_eq!(value, *expected, "{bytes:02x?}");
            assert_eq!(cursor, bytes.len(), "{bytes:02x?} must consume all");
        }
    }

    /// Cross-check counts against the `dnfile` reference implementation on
    /// real assemblies. Skipped when the machine-specific paths are absent.
    fn check_assembly(
        path: &str,
        expected_module: &str,
        expected_typedefs: usize,
        expected_methods: usize,
        expected_typerefs: usize,
        expected_memberrefs: usize,
    ) {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        let assembly = DotnetAssembly::parse(&bytes).unwrap_or_else(|e| {
            panic!("parse {path}: {e}");
        });
        assert_eq!(assembly.module_name, expected_module, "{path}");
        assert_eq!(
            assembly.table(0x02).len(),
            expected_typedefs,
            "{path} typedef count"
        );
        assert_eq!(
            assembly.table(0x06).len(),
            expected_methods,
            "{path} method count"
        );
        assert_eq!(
            assembly.table(0x01).len(),
            expected_typerefs,
            "{path} typeref count"
        );
        assert_eq!(
            assembly.table(0x0A).len(),
            expected_memberrefs,
            "{path} memberref count"
        );
        assert!(!assembly.runtime_version.is_empty(), "{path}");
        // Every method body must parse with a consistent header.
        let methods = assembly.table(0x06);
        let mut parsed = 0;
        for (row, cells) in methods.iter().enumerate() {
            if let Some(Cell::U4(rva)) = cells.first() {
                if *rva == 0 {
                    continue;
                }
                assembly
                    .method_body(&bytes, row)
                    .unwrap_or_else(|e| panic!("method {row} at rva {rva:#x}: {e}"));
                parsed += 1;
            }
        }
        assert!(parsed > 0, "{path} has no method bodies");
        println!(
            "{path}: module={} runtime={} typedefs={} methods={} bodies={}",
            assembly.module_name,
            assembly.runtime_version,
            assembly.table(0x02).len(),
            methods.len(),
            parsed
        );
        if let Some(info) = &assembly.assembly {
            println!("  assembly={} version={}", info.name, info.version);
        }
    }

    #[test]
    fn parses_real_assemblies() {
        check_assembly(
            "/Users/yukari/actions-runners/xcode-skills/bin/System.Drawing.Primitives.dll",
            "System.Drawing.Primitives.dll",
            20,
            438,
            83,
            127,
        );
        check_assembly(
            "/Applications/osu!.app/Contents/MacOS/osu!.dll",
            "osu!.dll",
            85,
            364,
            278,
            455,
        );
        check_assembly(
            "/Users/yukari/actions-runners/xcode-skills/bin/System.Collections.NonGeneric.dll",
            "System.Collections.NonGeneric.dll",
            24,
            293,
            61,
            133,
        );
        check_assembly(
            "/Applications/osu!.app/Contents/MacOS/Microsoft.CSharp.dll",
            "Microsoft.CSharp.dll",
            235,
            1720,
            184,
            592,
        );
    }

    #[test]
    fn rejects_non_pe_input() {
        let error = match DotnetAssembly::parse(b"not a pe file at all") {
            Ok(_) => panic!("non-PE input must not parse"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("PE"), "{error}");
    }
}
