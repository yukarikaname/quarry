//! Mach-O binary metadata parser (fat/thin, 32/64-bit, either endianness).
//!
//! Extracts the structural metadata agents triage native binaries with: the
//! mach header, load commands, segments with their sections, the symbol
//! table (`.symtab`/`nlist`), the UUID, the minimum OS/SDK versions and the
//! entry point. Fat (universal) binaries yield one slice per architecture.
//!
//! Scope notes: relocations are not decoded — modern toolchains emit chained
//! fixups (`LC_DYLD_CHAINED_FIXUPS`) instead of per-section relocation
//! entries, and no verifiable classic-relocation corpus exists on this host;
//! undefined symbols still expose a binary's imports. Exports/imports beyond
//! the symbol table (dyld info, exports tries) are not modeled.
//!
//! All multi-byte fields go through an endian-aware cursor and every read is
//! bounds-checked; malformed input yields an explicit error instead of a
//! partial parse.

use crate::error::{QuarryError, Result, err};

/// Error *value* for `map_err`/`ok_or_else` closures (those need the error
/// itself, not a `Result`; the standalone [`err`] helper returns a Result).
fn qerr(message: impl Into<String>) -> QuarryError {
    QuarryError(message.into())
}

/// Fat-header orientation decoded from the little-endian reading of the
/// first four bytes: (magic64, fields_big_endian).
///
/// On-disk layouts: `CA FE BA BE` = FAT_MAGIC (32-bit entries, big-endian
/// fields), `BE BA FE CA` = FAT_CIGAM (little-endian fields), `CA FE BA BF`
/// = FAT_MAGIC_64 (64-bit entries, big-endian fields), `BF BA FE CA` =
/// FAT_CIGAM_64. `CA FE BA BE` is also the Java class-file magic, so that
/// case is validated structurally before being claimed.
fn fat_orientation(bytes: &[u8]) -> Option<(bool, bool)> {
    if bytes.len() < 8 {
        return None;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic {
        0xbeba_feca => Some((false, true)),  // CA FE BA BE
        0xcafe_babe => Some((false, false)), // BE BA FE CA
        0xbfba_feca => Some((true, true)),   // CA FE BA BF
        0xcafe_babf => Some((true, false)),  // BF BA FE CA
        _ => None,
    }
}

/// True when the bytes are a Mach-O thin image or a fat (universal) header.
pub fn looks_like_macho(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic {
        // Thin images: magic compared as read little-endian.
        0xcffa_edfe | 0xfeed_facf | 0xcefa_edfe | 0xfeed_face => return true,
        _ => {}
    }
    match fat_orientation(bytes) {
        Some((magic64, big)) => fat_header_is_valid(bytes, magic64, big),
        None => false,
    }
}

/// Validate a fat header: plausible slice count, known architectures, and
/// every slice inside the file. This also keeps Java class files (whose
/// minor/major version pair reads as an implausible slice count) out.
fn fat_header_is_valid(bytes: &[u8], magic64: bool, big: bool) -> bool {
    let entry_size = if magic64 { 32 } else { 20 };
    let nfat = fat_u32(bytes, 4, big);
    if nfat == 0 || nfat > 16 {
        return false;
    }
    let header_size = 8 + usize::try_from(nfat).unwrap_or(0) * entry_size;
    if bytes.len() < header_size {
        return false;
    }
    for i in 0..nfat {
        let base = 8 + usize::try_from(i).unwrap_or(0) * entry_size;
        if !known_cpu_type(fat_u32(bytes, base, big)) {
            return false;
        }
        let (offset, size) = if magic64 {
            (
                fat_u64(bytes, base + 8, big),
                fat_u64(bytes, base + 16, big),
            )
        } else {
            (
                u64::from(fat_u32(bytes, base + 8, big)),
                u64::from(fat_u32(bytes, base + 12, big)),
            )
        };
        if offset >= bytes.len() as u64 || offset + size > bytes.len() as u64 {
            return false;
        }
    }
    true
}

fn known_cpu_type(cpu: u32) -> bool {
    matches!(
        cpu,
        6 | 7 | 8 | 12 | 18 | 0x0100_0007 | 0x0100_000C | 0x0100_0012
    )
}

fn fat_u32(bytes: &[u8], at: usize, big: bool) -> u32 {
    let slice = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    if big {
        u32::from_be_bytes(slice)
    } else {
        u32::from_le_bytes(slice)
    }
}

fn fat_u64(bytes: &[u8], at: usize, big: bool) -> u64 {
    let slice = [
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ];
    if big {
        u64::from_be_bytes(slice)
    } else {
        u64::from_le_bytes(slice)
    }
}

/// Endian-aware cursor over the Mach-O image.
struct Reader<'a> {
    bytes: &'a [u8],
    big: bool,
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], big: bool) -> Self {
        Self { bytes, big, pos: 0 }
    }

    fn at(&mut self, pos: u64) -> Result<()> {
        let pos = usize::try_from(pos)
            .map_err(|_| qerr(format!("Mach-O offset {pos:#x} does not fit this platform")))?;
        if pos > self.bytes.len() {
            return err(format!(
                "Mach-O offset {pos:#x} is past the end of the file ({} bytes)",
                self.bytes.len()
            ));
        }
        self.pos = pos;
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| qerr("Mach-O field offset overflows"))?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| {
            qerr(format!(
                "Mach-O field at {:#x} ({} bytes) runs past the end of the file",
                self.pos, len
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn uint(&mut self, len: usize) -> Result<u64> {
        let slice = self.take(len)?;
        let mut value: u64 = 0;
        if self.big {
            for &byte in slice {
                value = (value << 8) | u64::from(byte);
            }
        } else {
            for (i, &byte) in slice.iter().enumerate() {
                value |= u64::from(byte) << (8 * i);
            }
        }
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(self.uint(2)? as u16)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(self.uint(4)? as u32)
    }

    fn u64(&mut self) -> Result<u64> {
        self.uint(8)
    }

    /// A fixed-length, NUL-padded name field (segname/sectname: 16 bytes).
    fn name16(&mut self) -> Result<String> {
        let slice = self.take(16)?;
        let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
        Ok(String::from_utf8_lossy(&slice[..end]).into_owned())
    }
}

/// Render a 16.16-packed version number (minos/sdk fields).
fn render_version(packed: u32) -> String {
    format!(
        "{}.{}.{}",
        packed >> 16,
        (packed >> 8) & 0xff,
        packed & 0xff
    )
}

fn arch_name(cpu: u32, sub: u32) -> String {
    match (cpu, sub) {
        (0x0100_0007, _) => "x86_64".into(),
        (7, 3) => "i386".into(),
        (7, _) => "x86".into(),
        (0x0100_000C, 0x8000_0002) => "arm64e".into(),
        (0x0100_000C, 0x8000_000C) => "arm64e.x1".into(),
        (0x0100_000C, _) => "arm64".into(),
        (12, _) => "arm".into(),
        (0x0100_0012, _) => "powerpc64".into(),
        (18, _) => "powerpc".into(),
        (6, _) => "m68k".into(),
        (8, _) => "mips".into(),
        _ => format!("cpu_{cpu:#x}/{sub:#x}"),
    }
}

fn filetype_name(filetype: u32) -> String {
    match filetype {
        1 => "OBJECT".into(),
        2 => "EXECUTE".into(),
        3 => "FVMLIB".into(),
        4 => "CORE".into(),
        5 => "PRELOAD".into(),
        6 => "DYLIB".into(),
        7 => "DYLINKER".into(),
        8 => "BUNDLE".into(),
        9 => "DYLIB_STUB".into(),
        10 => "DSYM".into(),
        11 => "KEXT_BUNDLE".into(),
        other => format!("type_{other}"),
    }
}

/// N_TYPE bits of `n_type` (mask 0x0e).
pub fn symbol_type_name(n_type: u8) -> String {
    if n_type & 0xe0 == 0xe0 {
        return "STAB".into();
    }
    match n_type & 0x0e {
        0x0 => "UNDF".into(),
        0x2 => "ABS".into(),
        0x4 => "TEXT".into(),
        0x6 => "DATA".into(),
        0x8 => "BSS".into(),
        0xa => "COMM".into(),
        0xe => "SECT".into(),
        other => format!("ntype_{other:#x}"),
    }
}

pub fn symbol_binding(n_type: u8) -> &'static str {
    if n_type & 0x01 != 0 {
        "GLOBAL"
    } else {
        "LOCAL"
    }
}

/// One segment and its sections (LC_SEGMENT / LC_SEGMENT_64).
#[derive(Debug, Clone)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub nsects: u32,
    pub flags: u32,
}

/// One section within a segment (section_64 / section).
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub segment_name: String,
    /// Index of the owning segment in [`MachOSlice::segments`].
    pub segment_idx: u32,
    pub addr: u64,
    pub size: u64,
    pub offset: u64,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
}

/// One symbol-table entry (nlist_64 / nlist).
#[derive(Debug, Clone)]
pub struct Symbol {
    /// `(name_off, name_len)` into [`MachOFile::name_arena`].
    pub name_off: u32,
    pub name_len: u32,
    pub value: u64,
    /// Raw `n_type` byte (binding, type bits and stab marker combined).
    pub n_type: u8,
    /// 0-based index into [`MachOSlice::sections`] for SECT symbols, else
    /// -1 (undefined, absolute or stab).
    pub section_idx: i64,
    pub undefined: bool,
    pub stab: bool,
}

/// One architecture slice of a (possibly fat) Mach-O image.
#[derive(Debug, Clone)]
pub struct MachOSlice {
    /// Position in the fat header (0 for thin images).
    pub slice_idx: u32,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    /// LC_UUID payload, when present.
    pub uuid: Option<[u8; 16]>,
    /// LC_BUILD_VERSION / LC_VERSION_MIN_* minimum OS version ("a.b.c").
    pub minos: Option<String>,
    /// Matching SDK version, when present.
    pub sdk: Option<String>,
    /// LC_MAIN entry point mapped to a virtual address; 0 when unknown.
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// `LC_SYMTAB` entry count — header-derived and cheap; lazy loaders
    /// count symbols from it without walking the table.
    pub symtab_nsyms: u32,
}

impl MachOSlice {
    /// Rendered architecture name (x86_64, arm64e, ...).
    pub fn arch(&self) -> String {
        arch_name(self.cpu_type, self.cpu_subtype)
    }

    /// Rendered file type (EXECUTE, DYLIB, ...).
    pub fn type_name(&self) -> String {
        filetype_name(self.filetype)
    }
}

/// A parsed Mach-O input: one slice per architecture.
#[derive(Debug, Clone)]
pub struct MachOFile {
    pub slices: Vec<MachOSlice>,
    /// Symbol names, decoded from the string tables into one buffer at
    /// parse time — a multi-million-symbol image would otherwise pay one
    /// heap allocation per name.
    pub name_arena: Vec<u8>,
}

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
// LC_MAIN carries the LC_REQ_DYLD bit (0x80000000).
const LC_MAIN: u32 = 0x8000_0028;
const LC_BUILD_VERSION: u32 = 0x32;

impl MachOFile {
    /// Parse a Mach-O image (thin or fat), optionally skipping the
    /// symbol-table walk (selective loading — symbols are the only heavy
    /// part of a slice). Rejects non-Mach-O input, unknown magics and
    /// malformed structures explicitly.
    pub fn parse_with(bytes: &[u8], want_symbols: bool) -> Result<Self> {
        if bytes.len() < 8 {
            return err("Mach-O image is too short");
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut name_arena = Vec::new();
        let slices = match magic {
            0xcffa_edfe | 0xfeed_facf | 0xcefa_edfe | 0xfeed_face => {
                vec![parse_thin(
                    bytes,
                    0,
                    0,
                    bytes.len() as u64,
                    want_symbols,
                    &mut name_arena,
                )?]
            }
            _ if fat_orientation(bytes).is_some() => {
                let (magic64, big) = fat_orientation(bytes).expect("checked above");
                let nfat = fat_u32(bytes, 4, big);
                if nfat == 0 || nfat > 16 {
                    return err(format!("fat binary claims {nfat} slices (implausible)"));
                }
                let entry_size = if magic64 { 32 } else { 20 };
                let mut slices = Vec::with_capacity(usize::try_from(nfat).unwrap_or(0));
                for i in 0..nfat {
                    let base = 8 + usize::try_from(i).unwrap_or(0) * entry_size;
                    if base + entry_size > bytes.len() {
                        return err("fat header runs past the end of the file");
                    }
                    let offset = if magic64 {
                        fat_u64(bytes, base + 8, big)
                    } else {
                        u64::from(fat_u32(bytes, base + 8, big))
                    };
                    let size = if magic64 {
                        fat_u64(bytes, base + 16, big)
                    } else {
                        u64::from(fat_u32(bytes, base + 12, big))
                    };
                    let start =
                        usize::try_from(offset).map_err(|_| qerr("fat slice offset overflows"))?;
                    let end = usize::try_from(offset + size)
                        .map_err(|_| qerr("fat slice size overflows"))?;
                    if start >= bytes.len() || end > bytes.len() || end <= start {
                        return err(format!(
                            "fat slice {i} ({start:#x}..{end:#x}) is outside the file"
                        ));
                    }
                    slices.push(parse_thin(
                        bytes,
                        i,
                        offset,
                        offset + size,
                        want_symbols,
                        &mut name_arena,
                    )?);
                }
                slices
            }
            _ => return err("not a Mach-O file (unrecognized magic)"),
        };
        Ok(Self { slices, name_arena })
    }

    /// The symbol's name from the file-wide arena.
    pub fn symbol_name(&self, symbol: &Symbol) -> &str {
        crate::shared::names::get(&self.name_arena, symbol.name_off, symbol.name_len)
    }
}

/// Parse one thin Mach-O image. `base` is the slice's start within `bytes`
/// (0 for a standalone thin file); `limit` is its end within `bytes`.
///
/// Load-command file offsets (segment fileoff, section offset, symtab
/// symoff/stroff, LC_MAIN entryoff) are slice-relative inside fat images —
/// verified byte-for-byte against system fat binaries — so every offset is
/// rebased by `base` before indexing the image or comparing against slice
/// bounds. Stored segment/section offsets are absolute file offsets.
fn parse_thin(
    bytes: &[u8],
    slice_idx: u32,
    base: u64,
    limit: u64,
    want_symbols: bool,
    name_arena: &mut Vec<u8>,
) -> Result<MachOSlice> {
    let magic = u32::from_le_bytes([
        bytes[base as usize],
        bytes[base as usize + 1],
        bytes[base as usize + 2],
        bytes[base as usize + 3],
    ]);
    let (class64, big) = match magic {
        0xfeed_facf => (true, false),
        0xcffa_edfe => (true, true),
        0xfeed_face => (false, false),
        0xcefa_edfe => (false, true),
        _ => {
            return err(format!(
                "slice {slice_idx}: not a thin Mach-O (magic {magic:#x} at {base:#x})"
            ));
        }
    };
    let mut r = Reader::new(bytes, big);
    r.at(base)?;
    r.at(base + 4)?; // past magic
    let cpu_type = r.u32()?;
    let cpu_subtype = r.u32()?;
    let filetype = r.u32()?;
    let ncmds = r.u32()?;
    let sizeofcmds = r.u32()?;
    let flags = r.u32()?;
    let _reserved = if class64 { r.u32()? } else { 0 };

    let mut slice = MachOSlice {
        slice_idx,
        cpu_type,
        cpu_subtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
        uuid: None,
        minos: None,
        sdk: None,
        entry: 0,
        segments: Vec::new(),
        sections: Vec::new(),
        symbols: Vec::new(),
        symtab_nsyms: 0,
    };

    // Walk the load commands.
    let header_size = if class64 { 32 } else { 28 };
    let mut pos = base + header_size;
    let mut symtab: Option<(u64, u32, u64, u32)> = None;
    let mut main_entryoff: Option<u64> = None;
    for _ in 0..ncmds {
        r.at(pos)?;
        let cmd = r.u32()?;
        let cmdsize = r.u32()?;
        if cmdsize < 8 {
            return err(format!("load command {cmd:#x} has cmdsize {cmdsize} (< 8)"));
        }
        let cmd_end = pos
            .checked_add(u64::from(cmdsize))
            .ok_or_else(|| qerr("load command size overflows"))?;
        if cmd_end > limit {
            return err(format!(
                "load command {cmd:#x} at {pos:#x} runs past the slice end"
            ));
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                r.at(pos + 8)?;
                let seg_name = r.name16()?;
                let (vmaddr, vmsize, fileoff, filesize) = if class64 {
                    (r.u64()?, r.u64()?, r.u64()?, r.u64()?)
                } else {
                    (
                        u64::from(r.u32()?),
                        u64::from(r.u32()?),
                        u64::from(r.u32()?),
                        u64::from(r.u32()?),
                    )
                };
                let maxprot = r.u32()?;
                let initprot = r.u32()?;
                let nsects = r.u32()?;
                let seg_flags = r.u32()?;
                let segment_idx = slice.segments.len() as u32;
                slice.segments.push(Segment {
                    name: seg_name,
                    vmaddr,
                    vmsize,
                    // Slice-relative in fat images; store the absolute
                    // file offset within the input.
                    fileoff: fileoff + base,
                    filesize,
                    maxprot,
                    initprot,
                    nsects,
                    flags: seg_flags,
                });
                let mut sect_pos = r.pos as u64;
                let sect_size = if class64 { 80u64 } else { 68 };
                for _ in 0..nsects {
                    if sect_pos + sect_size > cmd_end {
                        return err(format!("section {sect_pos:#x} runs past its load command"));
                    }
                    r.at(sect_pos)?;
                    let sect_name = r.name16()?;
                    let segname = r.name16()?;
                    let (addr, size) = if class64 {
                        (r.u64()?, r.u64()?)
                    } else {
                        (u64::from(r.u32()?), u64::from(r.u32()?))
                    };
                    // section.offset/align/reloff/nreloc/flags are u32 in
                    // both 32- and 64-bit section layouts; offset is
                    // slice-relative in fat images.
                    let offset = base + u64::from(r.u32()?);
                    let align = r.u32()?;
                    let reloff = r.u32()?;
                    let nreloc = r.u32()?;
                    let sect_flags = r.u32()?;
                    if class64 {
                        let _reserved1 = r.u32()?;
                        let _reserved2 = r.u32()?;
                    } else {
                        let _reserved = r.u32()?;
                    }
                    slice.sections.push(Section {
                        name: sect_name,
                        segment_name: segname,
                        segment_idx,
                        addr,
                        size,
                        offset,
                        align,
                        reloff,
                        nreloc,
                        flags: sect_flags,
                    });
                    sect_pos += sect_size;
                }
            }
            LC_SYMTAB => {
                r.at(pos + 8)?;
                let symoff = r.u32()?;
                let nsyms = r.u32()?;
                let stroff = r.u32()?;
                let strsize = r.u32()?;
                // Both offsets are slice-relative in fat images.
                symtab = Some((
                    base + u64::from(symoff),
                    nsyms,
                    base + u64::from(stroff),
                    strsize,
                ));
            }
            LC_UUID => {
                r.at(pos + 8)?;
                let uuid_slice = r.take(16)?;
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(uuid_slice);
                slice.uuid = Some(uuid);
            }
            LC_BUILD_VERSION => {
                r.at(pos + 8)?;
                let _platform = r.u32()?;
                let minos = r.u32()?;
                let sdk = r.u32()?;
                slice.minos = Some(render_version(minos));
                slice.sdk = Some(render_version(sdk));
            }
            LC_VERSION_MIN_MACOSX | LC_VERSION_MIN_IPHONEOS => {
                r.at(pos + 8)?;
                let version = r.u32()?;
                let sdk = r.u32()?;
                slice.minos = Some(render_version(version));
                slice.sdk = Some(render_version(sdk));
            }
            LC_MAIN => {
                r.at(pos + 8)?;
                // entryoff is slice-relative in fat images.
                main_entryoff = Some(base + u64::from(r.u32()?));
            }
            _ => {}
        }
        pos = cmd_end;
    }

    // The entry count is header-derived and cheap; keep it even when the
    // symbol walk is skipped — lazy loaders count from it.
    slice.symtab_nsyms = symtab.map_or(0, |(_, nsyms, _, _)| nsyms);

    // Symbol table: entries live between symoff and stroff; the string
    // table follows. Resolve n_sect against the sections collected above.
    // Skipped entirely under selective loading.
    if want_symbols {
        if let Some((symoff, nsyms, stroff, strsize)) = symtab {
            let stride: u64 = if class64 { 16 } else { 12 };
            if stroff < symoff + u64::from(nsyms) * stride {
                return err(format!(
                    "symbol table ({nsyms} entries) overlaps its string table"
                ));
            }
            if stroff + u64::from(strsize) > limit {
                return err("symbol string table runs past the slice end");
            }
            let heap_start = usize::try_from(stroff).unwrap_or(usize::MAX);
            let heap_end = heap_start + usize::try_from(strsize).unwrap_or(0);
            let heap = bytes
                .get(heap_start..heap_end)
                .ok_or_else(|| qerr("symbol string table is outside the file"))?;
            let mut symbols = Vec::with_capacity(usize::try_from(nsyms).unwrap_or(0));
            for i in 0..nsyms {
                let entry_pos = symoff + u64::from(i) * stride;
                r.at(entry_pos)?;
                let (name_offset, value, n_type, n_sect, n_desc) = if class64 {
                    // nlist_64: name u32, type u8, sect u8, desc u16, value u64.
                    let name_offset = r.u32()?;
                    let n_type = r.u8()?;
                    let n_sect = r.u8()?;
                    let n_desc = r.u16()?;
                    let value = r.u64()?;
                    (name_offset, value, n_type, n_sect, n_desc)
                } else {
                    // nlist: name u32, value u32, type u8, sect u8, desc u16.
                    let name_offset = r.u32()?;
                    let value = u64::from(r.u32()?);
                    let n_type = r.u8()?;
                    let n_sect = r.u8()?;
                    let n_desc = r.u16()?;
                    (name_offset, value, n_type, n_sect, n_desc)
                };
                let _ = n_desc;
                let (name_off, name_len) = if name_offset == 0 {
                    (0, 0)
                } else {
                    crate::shared::names::push(heap, name_offset, name_arena)?
                };
                let stab = n_type & 0xe0 == 0xe0;
                let type_bits = n_type & 0x0e;
                let undefined = !stab && type_bits == 0x0;
                let section_idx = if !stab && type_bits == 0xe {
                    let idx = i64::from(n_sect).checked_sub(1).ok_or_else(|| {
                        QuarryError(format!(
                            "symbol {} has n_sect 0 with SECT type",
                            crate::shared::names::get(name_arena, name_off, name_len)
                        ))
                    })?;
                    if usize::try_from(idx).unwrap_or(usize::MAX) >= slice.sections.len() {
                        return err(format!(
                            "symbol {} references section index {n_sect}, past the {} sections",
                            crate::shared::names::get(name_arena, name_off, name_len),
                            slice.sections.len()
                        ));
                    }
                    idx
                } else {
                    -1
                };
                symbols.push(Symbol {
                    name_off,
                    name_len,
                    value,
                    n_type,
                    section_idx,
                    undefined,
                    stab,
                });
            }
            slice.symbols = symbols;
        }
    }

    // LC_MAIN's entryoff (rebased to an absolute file offset) is mapped
    // into the segment that covers it to report the entry as a virtual
    // address.
    if let Some(entryoff) = main_entryoff {
        if let Some(segment) = slice.segments.iter().find(|segment| {
            segment.fileoff <= entryoff && entryoff < segment.fileoff + segment.filesize
        }) {
            slice.entry = segment.vmaddr + (entryoff - segment.fileoff);
        }
    }
    Ok(slice)
}
