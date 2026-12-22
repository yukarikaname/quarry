//! ELF binary metadata parser (ELF32/ELF64, little- and big-endian).
//!
//! Extracts the structural metadata agents triage native binaries with: the
//! file header, section table, program headers, symbol tables (`.symtab` and
//! `.dynsym`), relocation sections (`SHT_REL`/`SHT_RELA`) and the `.dynamic`
//! table (DT_NEEDED dependencies, SONAME, RPATH/RUNPATH). There is no
//! disassembly and no relocation is applied — this is a read-only metadata
//! view of the format defined by the gABI/ELF specification.
//!
//! All multi-byte fields go through an endian-aware cursor and every read is
//! bounds-checked; malformed input yields an explicit error instead of a
//! partial parse. Extended numbering (e_shnum = 0, e_shstrndx = 0xffff,
//! e_phnum = 0xffff) is rejected explicitly rather than silently misread.

use crate::error::{QuarryError, Result, err};

/// Error *value* for `map_err`/`ok_or_else` closures (those need the error
/// itself, not a `Result`; the standalone [`err`] helper returns a Result).
fn qerr(message: impl Into<String>) -> QuarryError {
    QuarryError(message.into())
}

/// True when the bytes carry the ELF magic (`\x7fELF`).
pub fn looks_like_elf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
}

/// Endian-aware cursor over the ELF image.
struct Reader<'a> {
    bytes: &'a [u8],
    little: bool,
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], little: bool) -> Self {
        Self {
            bytes,
            little,
            pos: 0,
        }
    }

    /// Move the cursor to an absolute position, bounds-checked.
    fn at(&mut self, pos: u64) -> Result<()> {
        let pos = usize::try_from(pos)
            .map_err(|_| qerr(format!("ELF offset {pos:#x} does not fit this platform")))?;
        if pos > self.bytes.len() {
            return err(format!(
                "ELF offset {pos:#x} is past the end of the file ({} bytes)",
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
            .ok_or_else(|| qerr("ELF field offset overflows"))?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| {
            qerr(format!(
                "ELF field at {:#x} ({} bytes) runs past the end of the file",
                self.pos, len
            ))
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Unsigned integer of 1..=8 bytes in the file's endianness.
    fn uint(&mut self, len: usize) -> Result<u64> {
        let slice = self.take(len)?;
        let mut value: u64 = 0;
        if self.little {
            for (i, &byte) in slice.iter().enumerate() {
                value |= u64::from(byte) << (8 * i);
            }
        } else {
            for &byte in slice {
                value = (value << 8) | u64::from(byte);
            }
        }
        Ok(value)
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
}

/// Read one NUL-terminated string from a string-table heap.
fn heap_string(heap: &[u8], offset: u64) -> Result<String> {
    let start = usize::try_from(offset).map_err(|_| {
        qerr(format!(
            "string offset {offset:#x} does not fit this platform"
        ))
    })?;
    if start >= heap.len() {
        return err(format!(
            "string offset {offset:#x} is past the end of its heap ({} bytes)",
            heap.len()
        ));
    }
    let end = heap[start..]
        .iter()
        .position(|b| *b == 0)
        .map(|p| start + p)
        .unwrap_or(heap.len());
    Ok(String::from_utf8_lossy(&heap[start..end]).into_owned())
}

/// Slice a section's file content out of the image (borrowed), bounds-checked.
fn section_bytes<'a>(bytes: &'a [u8], section: &Section) -> Result<&'a [u8]> {
    let start = usize::try_from(section.offset)
        .map_err(|_| qerr(format!("section offset {:x} does not fit", section.offset)))?;
    let size = usize::try_from(section.size)
        .map_err(|_| qerr(format!("section size {:x} does not fit", section.size)))?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| qerr("section size overflows"))?;
    bytes.get(start..end).ok_or_else(|| {
        qerr(format!(
            "section '{}' ({start:#x}..{end:#x}) runs past the end of the file ({} bytes)",
            section.name,
            bytes.len()
        ))
    })
}

fn machine_name(machine: u16) -> String {
    match machine {
        2 => "sparc".into(),
        3 => "x86".into(),
        4 => "m68k".into(),
        8 => "mips".into(),
        15 => "parisc".into(),
        20 => "powerpc".into(),
        21 => "powerpc64".into(),
        22 => "s390".into(),
        40 => "arm".into(),
        50 => "ia64".into(),
        62 => "x86-64".into(),
        183 => "aarch64".into(),
        243 => "riscv".into(),
        258 => "loongarch".into(),
        other => format!("machine_{other}"),
    }
}

fn elf_type(kind: u16) -> String {
    match kind {
        1 => "REL".into(),
        2 => "EXEC".into(),
        3 => "DYN".into(),
        4 => "CORE".into(),
        other => format!("type_{other}"),
    }
}

fn section_type(sec_type: u32) -> String {
    match sec_type {
        0 => "NULL".into(),
        1 => "PROGBITS".into(),
        2 => "SYMTAB".into(),
        3 => "STRTAB".into(),
        4 => "RELA".into(),
        5 => "HASH".into(),
        6 => "DYNAMIC".into(),
        7 => "NOTE".into(),
        8 => "NOBITS".into(),
        9 => "REL".into(),
        10 => "SHIB".into(),
        11 => "DYNSYM".into(),
        14 => "INIT_ARRAY".into(),
        15 => "FINI_ARRAY".into(),
        16 => "PREALLOC_ARRAY".into(),
        17 => "GROUP".into(),
        other => format!("sht_{other:#x}"),
    }
}

fn segment_type(seg_type: u32) -> String {
    match seg_type {
        0 => "NULL".into(),
        1 => "LOAD".into(),
        2 => "DYNAMIC".into(),
        3 => "INTERP".into(),
        4 => "NOTE".into(),
        5 => "SHLIB".into(),
        6 => "PHDR".into(),
        7 => "TLS".into(),
        0x6474_e550 => "GNU_EH_FRAME".into(),
        0x6474_e551 => "GNU_STACK".into(),
        0x6474_e552 => "GNU_RELRO".into(),
        0x6fff_ef55 => "GNU_PROPERTY".into(),
        other => format!("pt_{other:#x}"),
    }
}

fn symbol_bind(bind: u8) -> String {
    match bind {
        0 => "LOCAL".into(),
        1 => "GLOBAL".into(),
        2 => "WEAK".into(),
        other => format!("bind_{other}"),
    }
}

fn symbol_type(sym_type: u8) -> String {
    match sym_type {
        0 => "NOTYPE".into(),
        1 => "OBJECT".into(),
        2 => "FUNC".into(),
        3 => "SECTION".into(),
        4 => "FILE".into(),
        5 => "COMMON".into(),
        6 => "TLS".into(),
        other => format!("symtype_{other}"),
    }
}

fn symbol_visibility(visibility: u8) -> String {
    match visibility {
        0 => "DEFAULT".into(),
        1 => "INTERNAL".into(),
        2 => "HIDDEN".into(),
        3 => "PROTECTED".into(),
        other => format!("vis_{other}"),
    }
}

fn dynamic_tag(tag: i64) -> String {
    match tag {
        0 => "NULL".into(),
        1 => "NEEDED".into(),
        5 => "STRTAB".into(),
        6 => "SYMTAB".into(),
        7 => "RELA".into(),
        8 => "RELASZ".into(),
        9 => "RELAENT".into(),
        10 => "STRSZ".into(),
        11 => "SYMENT".into(),
        12 => "INIT".into(),
        13 => "FINI".into(),
        14 => "SONAME".into(),
        15 => "RPATH".into(),
        16 => "SYMBOLIC".into(),
        17 => "REL".into(),
        18 => "RELSZ".into(),
        19 => "RELENT".into(),
        20 => "PLTREL".into(),
        21 => "DEBUG".into(),
        22 => "TEXTREL".into(),
        23 => "JMPREL".into(),
        24 => "BIND_NOW".into(),
        25 => "INIT_ARRAY".into(),
        26 => "FINI_ARRAY".into(),
        27 => "INIT_ARRAYSZ".into(),
        28 => "FINI_ARRAYSZ".into(),
        29 => "RUNPATH".into(),
        30 => "FLAGS".into(),
        32 => "ENCODING".into(),
        0x6f_ffef => "GNU_HASH".into(),
        0x6fff_fffe => "VERNEED".into(),
        0x6fff_ffff => "VERSYM".into(),
        0x6fff_fffb => "FLAGS_1".into(),
        other => format!("DT_{other}"),
    }
}

/// Resolve `st_shndx` to a readable label.
fn shndx_name(shndx: u16, sections: &[Section]) -> String {
    match shndx {
        0 => "UNDEF".into(),
        0xfff1 => "ABS".into(),
        0xfff2 => "COMMON".into(),
        0xffff => "XINDEX".into(),
        other => sections
            .get(usize::from(other))
            .map(|section| section.name.clone())
            .unwrap_or_else(|| format!("shndx_{other}")),
    }
}

/// A section-table entry (names resolved from `.shstrtab`).
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    /// Raw `sh_type` (SHT_* value).
    pub sec_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
    pub entsize: u64,
}

/// A program-header entry.
#[derive(Debug, Clone)]
pub struct Segment {
    /// Raw `p_type` (PT_* value).
    pub seg_type: u32,
    /// PF_R (4) | PF_W (2) | PF_X (1) bits.
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// One resolved symbol-table section (`.symtab` or `.dynsym`).
#[derive(Debug, Clone)]
pub struct SymbolTable {
    /// Index of the owning section in [`ElfFile::sections`].
    pub section_idx: u32,
    /// `"symtab"` or `"dynsym"` (by section type, not section name).
    pub table: &'static str,
    pub symbols: Vec<Symbol>,
}

/// One symbol-table entry.
#[derive(Debug, Clone)]
pub struct Symbol {
    /// `(name_off, name_len)` into [`ElfFile::name_arena`].
    pub name_off: u32,
    pub name_len: u32,
    pub value: u64,
    pub size: u64,
    /// Raw `st_info` binding (0 local, 1 global, 2 weak).
    pub bind: u8,
    /// Raw `st_info` type (0 notype, 1 object, 2 func, ...).
    pub sym_type: u8,
    /// Raw `st_other` visibility (0 default, 1 internal, 2 hidden, 3 protected).
    pub visibility: u8,
    /// Raw `st_shndx` (0 UNDEF, 1 ABS, 0xfff2 COMMON, else section index).
    pub shndx: u16,
    /// `st_shndx` resolved to a section name or special label.
    pub shndx_name: String,
}

/// One relocation section (`SHT_REL` or `SHT_RELA`).
#[derive(Debug, Clone)]
pub struct RelocationGroup {
    /// Name of the relocation section itself (`.rela.dyn`, `.rela.plt`,
    /// `.rel.text`, ...).
    pub source_name: String,
    /// `sh_info`: index of the section being relocated.
    pub target_section_idx: u32,
    /// Resolved name of the section being relocated.
    pub target_name: String,
    /// Index of the linked symbol table section (`sh_link`).
    pub symtab_section_idx: u32,
    /// `"symtab"` or `"dynsym"` for the linked symbol table ("" when the
    /// link does not point at a symbol table section).
    pub symtab: String,
    pub entries: Vec<Relocation>,
}

/// One relocation entry. Symbol names are resolved at load time from the
/// linked symbol table (see `symtab_section_idx`) rather than stored per
/// entry — relocation-heavy binaries would otherwise pay one string
/// allocation per entry.
#[derive(Debug, Clone)]
pub struct Relocation {
    /// Target virtual address of the reference (`r_offset`). For dynamic
    /// relocation sections this is an image virtual address, not an
    /// offset within the target section.
    pub offset: u64,
    /// Index into the linked symbol table.
    pub sym_idx: u32,
    /// Raw relocation type (R_* value, machine-specific).
    pub sym_type: u32,
    /// Explicit addend (`SHT_RELA`), or the word read from the target section
    /// (`SHT_REL`); `None` when that word is unavailable (e.g. NOBITS target).
    pub addend: Option<i64>,
}

/// One `.dynamic` entry.
#[derive(Debug, Clone)]
pub struct DynamicEntry {
    /// Raw `d_tag` (DT_* value).
    pub tag: i64,
    pub value: u64,
    /// Resolved string for pointer-valued tags (NEEDED/SONAME/RPATH/RUNPATH).
    pub name: String,
}

/// A parsed ELF image: header fields plus every structural table.
#[derive(Debug, Clone)]
pub struct ElfFile {
    /// 1 = ELF32, 2 = ELF64.
    pub class: u8,
    /// True when the image is little-endian.
    pub little: bool,
    /// Raw `e_type` (ET_* value).
    pub kind: u16,
    /// Raw `e_machine` (EM_* value).
    pub machine: u16,
    /// `e_ident[EI_OSABI]`.
    pub os_abi: u8,
    pub version: u32,
    pub entry: u64,
    pub flags: u64,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub symbol_tables: Vec<SymbolTable>,
    pub relocations: Vec<RelocationGroup>,
    pub dynamic: Vec<DynamicEntry>,
    /// Symbol names, decoded from the string tables into one buffer at
    /// parse time — see [`crate::shared::names`].
    pub name_arena: Vec<u8>,
}

/// Which optional tables to parse — selective loading skips the heavy
/// symbol/relocation/dynamic walks when the query does not name them.
/// Sections, segments and the header are always parsed (they are small and
/// most queries need them).
#[derive(Debug, Clone, Copy)]
pub struct PartMask {
    pub symbols: bool,
    pub relocations: bool,
    pub dynamic: bool,
}

impl ElfFile {
    /// Parse an ELF image, walking only the optional tables named in `parts`
    /// (selective loading). Rejects non-ELF input and unsupported classes,
    /// endianness values, versions and extended numbering explicitly.
    pub fn parse_with(bytes: &[u8], parts: PartMask) -> Result<Self> {
        if !looks_like_elf(bytes) {
            return err("not an ELF file (missing \\x7fELF magic)");
        }
        let class = bytes[4];
        let data = bytes[5];
        if class != 1 && class != 2 {
            return err(format!(
                "unsupported ELF class {class} (expected 1 = ELF32 or 2 = ELF64)"
            ));
        }
        if data != 1 && data != 2 {
            return err(format!(
                "unsupported ELF data encoding {data} (expected 1 = little-endian or 2 = big-endian)"
            ));
        }
        let class64 = class == 2;
        let little = data == 1;
        let mut r = Reader::new(bytes, little);
        r.at(16)?; // past e_ident
        let kind = r.u16()?;
        let machine = r.u16()?;
        let version = r.u32()?;
        if version != 1 {
            return err(format!("unsupported ELF version {version} (expected 1)"));
        }
        let (entry, phoff, shoff) = if class64 {
            (r.u64()?, r.u64()?, r.u64()?)
        } else {
            (
                u64::from(r.u32()?),
                u64::from(r.u32()?),
                u64::from(r.u32()?),
            )
        };
        let flags = u64::from(r.u32()?);
        let ehsize = r.u16()?;
        let expected_ehsize = if class64 { 64 } else { 52 };
        if ehsize != expected_ehsize {
            return err(format!(
                "invalid ELF header size {ehsize} (expected {expected_ehsize})"
            ));
        }
        let phentsize = r.u16()?;
        let phnum = r.u16()?;
        let shentsize = r.u16()?;
        let shnum = r.u16()?;
        let shstrndx = r.u16()?;

        let sections = parse_sections(bytes, little, class64, shoff, shentsize, shnum, shstrndx)?;
        let segments = parse_segments(bytes, little, class64, phoff, phentsize, phnum)?;
        let mut name_arena = Vec::new();
        let symbol_tables = if parts.symbols {
            parse_symbol_tables(bytes, little, class64, &sections, &mut name_arena)?
        } else {
            Vec::new()
        };
        let relocations = if parts.relocations {
            parse_relocations(bytes, little, class64, &sections)?
        } else {
            Vec::new()
        };
        let dynamic = if parts.dynamic {
            parse_dynamic(bytes, little, class64, &sections)?
        } else {
            Vec::new()
        };
        Ok(Self {
            class,
            little,
            kind,
            machine,
            os_abi: bytes[7],
            version,
            entry,
            flags,
            sections,
            segments,
            symbol_tables,
            relocations,
            dynamic,
            name_arena,
        })
    }

    /// Rendered file type (REL/EXEC/DYN/CORE).
    pub fn type_name(&self) -> String {
        elf_type(self.kind)
    }

    /// The symbol's name from the file-wide arena.
    pub fn symbol_name(&self, symbol: &Symbol) -> &str {
        crate::shared::names::get(&self.name_arena, symbol.name_off, symbol.name_len)
    }

    /// Rendered machine (x86, x86-64, arm, aarch64, ...).
    pub fn machine_name(&self) -> String {
        machine_name(self.machine)
    }

    /// Rendered section type.
    pub fn section_type_name(&self, sec_type: u32) -> String {
        section_type(sec_type)
    }

    /// Rendered program-header type.
    pub fn segment_type_name(&self, seg_type: u32) -> String {
        segment_type(seg_type)
    }

    /// Rendered symbol binding.
    pub fn symbol_bind_name(&self, bind: u8) -> String {
        symbol_bind(bind)
    }

    /// Rendered symbol type.
    pub fn symbol_type_name(&self, sym_type: u8) -> String {
        symbol_type(sym_type)
    }

    /// Rendered symbol visibility.
    pub fn symbol_visibility_name(&self, visibility: u8) -> String {
        symbol_visibility(visibility)
    }

    /// Rendered dynamic tag.
    pub fn dynamic_tag_name(&self, tag: i64) -> String {
        dynamic_tag(tag)
    }
}

fn parse_sections(
    bytes: &[u8],
    little: bool,
    class64: bool,
    shoff: u64,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
) -> Result<Vec<Section>> {
    if shoff == 0 {
        return err("ELF file carries no section headers");
    }
    let shdr_size = if class64 { 64 } else { 40 };
    if shentsize < shdr_size as u16 {
        return err(format!(
            "invalid section header entry size {shentsize} (expected at least {shdr_size})"
        ));
    }
    if shnum == 0 {
        return err("extended section numbering (e_shnum = 0) is not supported");
    }
    if shstrndx == 0xffff {
        return err("extended section header string table index (0xffff) is not supported");
    }
    let mut raw = Vec::with_capacity(usize::from(shnum));
    let mut names = Vec::with_capacity(usize::from(shnum));
    let stride = u64::from(shentsize);
    for i in 0..shnum {
        let base = shoff
            .checked_add(
                u64::from(i)
                    .checked_mul(stride)
                    .ok_or_else(|| qerr("section header table offset overflows"))?,
            )
            .ok_or_else(|| qerr("section header table offset overflows"))?;
        let mut r = Reader::new(bytes, little);
        r.at(base)?;
        let name = r.u32()?;
        let sec_type = r.u32()?;
        let (flags, addr, offset, size) = if class64 {
            (r.u64()?, r.u64()?, r.u64()?, r.u64()?)
        } else {
            (
                u64::from(r.u32()?),
                u64::from(r.u32()?),
                u64::from(r.u32()?),
                u64::from(r.u32()?),
            )
        };
        let link = r.u32()?;
        let info = r.u32()?;
        let (addralign, entsize) = if class64 {
            (r.u64()?, r.u64()?)
        } else {
            (u64::from(r.u32()?), u64::from(r.u32()?))
        };
        raw.push(Section {
            name: String::new(),
            sec_type,
            flags,
            addr,
            offset,
            size,
            link,
            info,
            addralign,
            entsize,
        });
        names.push(name);
    }
    // Resolve names from the section-header string table; entry 0 is the
    // mandatory empty-name NULL section.
    let shstr = raw
        .get(usize::from(shstrndx))
        .ok_or_else(|| qerr("section header string table index is out of range"))?;
    let heap: &[u8] = if shstr.size == 0 {
        &[]
    } else {
        section_bytes(bytes, shstr)?
    };
    for (section, name_offset) in raw.iter_mut().zip(names) {
        section.name = if name_offset == 0 {
            String::new()
        } else {
            heap_string(heap, u64::from(name_offset))?
        };
    }
    Ok(raw)
}

fn parse_segments(
    bytes: &[u8],
    little: bool,
    class64: bool,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
) -> Result<Vec<Segment>> {
    if phoff == 0 || phnum == 0 {
        return Ok(Vec::new());
    }
    let phdr_size = if class64 { 56 } else { 32 };
    if phentsize < phdr_size as u16 {
        return err(format!(
            "invalid program header entry size {phentsize} (expected at least {phdr_size})"
        ));
    }
    if phnum == 0xffff {
        return err("extended program header count (0xffff) is not supported");
    }
    let mut segments = Vec::with_capacity(usize::from(phnum));
    let stride = u64::from(phentsize);
    for i in 0..phnum {
        let base = phoff
            .checked_add(
                u64::from(i)
                    .checked_mul(stride)
                    .ok_or_else(|| qerr("program header table offset overflows"))?,
            )
            .ok_or_else(|| qerr("program header table offset overflows"))?;
        let mut r = Reader::new(bytes, little);
        r.at(base)?;
        let seg_type = r.u32()?;
        if class64 {
            let flags = r.u32()?;
            segments.push(Segment {
                seg_type,
                flags,
                offset: r.u64()?,
                vaddr: r.u64()?,
                paddr: r.u64()?,
                filesz: r.u64()?,
                memsz: r.u64()?,
                align: r.u64()?,
            });
        } else {
            let offset = r.u32()?;
            let vaddr = r.u32()?;
            let paddr = r.u32()?;
            let filesz = r.u32()?;
            let memsz = r.u32()?;
            let flags = r.u32()?;
            let align = r.u32()?;
            segments.push(Segment {
                seg_type,
                flags,
                offset: u64::from(offset),
                vaddr: u64::from(vaddr),
                paddr: u64::from(paddr),
                filesz: u64::from(filesz),
                memsz: u64::from(memsz),
                align: u64::from(align),
            });
        }
    }
    Ok(segments)
}

fn parse_symbol_tables(
    bytes: &[u8],
    little: bool,
    class64: bool,
    sections: &[Section],
    name_arena: &mut Vec<u8>,
) -> Result<Vec<SymbolTable>> {
    let mut tables = Vec::new();
    for (section_idx, section) in sections.iter().enumerate() {
        let table = match section.sec_type {
            2 => "symtab",
            11 => "dynsym",
            _ => continue,
        };
        let heap = {
            let strtab = sections
                .get(usize::try_from(section.link).unwrap_or(usize::MAX))
                .ok_or_else(|| {
                    qerr(format!(
                        "symbol table section '{}' has an out-of-range sh_link {}",
                        section.name, section.link
                    ))
                })?;
            if strtab.size == 0 {
                &[]
            } else {
                section_bytes(bytes, strtab)?
            }
        };
        let entry_size = expected_symbol_size(class64);
        if section.entsize != 0 && section.entsize != entry_size {
            return err(format!(
                "symbol table section '{}' has entry size {} (expected {entry_size})",
                section.name, section.entsize
            ));
        }
        let count = section.size / entry_size;
        let mut symbols = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 0..count {
            let base = table_entry_offset(section.offset, i, entry_size, &section.name)?;
            let mut r = Reader::new(bytes, little);
            r.at(base)?;
            let (name_offset, value, size, bind, sym_type, visibility, shndx) = if class64 {
                // Elf64_Sym: name u32, info u8, other u8, shndx u16,
                //            value u64, size u64.
                let name_offset = r.u32()?;
                let info = r.u8()?;
                let other = r.u8()?;
                let shndx = r.u16()?;
                let value = r.u64()?;
                let size = r.u64()?;
                (
                    name_offset,
                    value,
                    size,
                    info >> 4,
                    info & 0x0f,
                    other & 0x03,
                    shndx,
                )
            } else {
                // Elf32_Sym: name u32, value u32, size u32,
                //            info u8, other u8, shndx u16.
                let name_offset = r.u32()?;
                let value = r.u32()?;
                let size = r.u32()?;
                let info = r.u8()?;
                let other = r.u8()?;
                let shndx = r.u16()?;
                (
                    name_offset,
                    u64::from(value),
                    u64::from(size),
                    info >> 4,
                    info & 0x0f,
                    other & 0x03,
                    shndx,
                )
            };
            // Index 0 is the mandated empty first symbol.
            let (name_off, name_len) = if name_offset == 0 {
                (0, 0)
            } else {
                crate::shared::names::push(heap, name_offset, name_arena)?
            };
            symbols.push(Symbol {
                name_off,
                name_len,
                value,
                size,
                bind,
                sym_type,
                visibility,
                shndx,
                shndx_name: shndx_name(shndx, sections),
            });
        }
        tables.push(SymbolTable {
            section_idx: section_idx as u32,
            table,
            symbols,
        });
    }
    Ok(tables)
}

/// Byte offset of entry `i` in a table that starts at `offset` with
/// `entry_size`-byte entries.
fn table_entry_offset(offset: u64, i: u64, entry_size: u64, what: &str) -> Result<u64> {
    offset
        .checked_add(
            i.checked_mul(entry_size)
                .ok_or_else(|| qerr(format!("{what} table offset overflows")))?,
        )
        .ok_or_else(|| qerr(format!("{what} table offset overflows")))
}

fn expected_symbol_size(class64: bool) -> u64 {
    if class64 { 24 } else { 16 }
}

fn parse_relocations(
    bytes: &[u8],
    little: bool,
    class64: bool,
    sections: &[Section],
) -> Result<Vec<RelocationGroup>> {
    let mut groups = Vec::new();
    for section in sections.iter() {
        let is_rela = match section.sec_type {
            4 => true,
            9 => false,
            _ => continue,
        };
        let entry_size = match (class64, is_rela) {
            (true, true) => 24,  // Elf64_Rela
            (true, false) => 16, // rare 64-bit SHT_REL (no addend field)
            (false, true) => 12, // Elf32_Rela
            (false, false) => 8, // Elf32_Rel
        };
        if section.entsize != 0 && section.entsize != entry_size {
            return err(format!(
                "relocation section '{}' has entry size {} (expected {entry_size})",
                section.name, section.entsize
            ));
        }
        let target_section_idx = section.info;
        let target_name = sections
            .get(usize::try_from(target_section_idx).unwrap_or(usize::MAX))
            .map(|target| target.name.clone())
            .unwrap_or_default();
        // The linked symbol table is named by its section type; entry symbol
        // names resolve at load time (see RelocationGroup::symtab_section_idx).
        let symtab = sections
            .get(usize::try_from(section.link).unwrap_or(usize::MAX))
            .map(|linked| match linked.sec_type {
                2 => "symtab",
                11 => "dynsym",
                _ => "",
            })
            .unwrap_or("");
        let count = section.size / entry_size;
        let mut entries = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for i in 0..count {
            let base = table_entry_offset(
                section.offset,
                i,
                entry_size,
                &format!("relocation section '{}'", section.name),
            )?;
            let mut r = Reader::new(bytes, little);
            r.at(base)?;
            let offset = if class64 {
                r.u64()?
            } else {
                u64::from(r.u32()?)
            };
            let (sym_idx, sym_type) = if class64 {
                let info = r.u64()?;
                ((info >> 32) as u32, (info & 0xffff_ffff) as u32)
            } else {
                let info = r.u32()?;
                (info >> 8, info & 0xff)
            };
            let addend = if is_rela {
                Some(if class64 {
                    r.u64()? as i64
                } else {
                    i64::from(r.u32()? as i32)
                })
            } else {
                read_target_word(bytes, sections, offset, class64, little)?
            };
            entries.push(Relocation {
                offset,
                sym_idx,
                sym_type,
                addend,
            });
        }
        groups.push(RelocationGroup {
            source_name: section.name.clone(),
            target_section_idx,
            target_name,
            symtab_section_idx: section.link,
            symtab: symtab.to_string(),
            entries,
        });
    }
    Ok(groups)
}

/// Read the target word an `SHT_REL` entry implicitly relocates (the addend
/// lives in the section contents, not in the entry). `r_offset` is the
/// target virtual address, so the word is read from whichever `PROGBITS`
/// section covers that address — this also serves `.rel.dyn`, whose
/// `sh_info` is 0 and names no single target section. Returns `None` when
/// no section covers the address (NOBITS target, gap, or out-of-range).
fn read_target_word(
    bytes: &[u8],
    sections: &[Section],
    vaddr: u64,
    class64: bool,
    little: bool,
) -> Result<Option<i64>> {
    let width = if class64 { 8 } else { 4 };
    let Some(target) = sections.iter().find(|section| {
        section.sec_type == 1
            && section.addr <= vaddr
            && vaddr.saturating_add(width) <= section.addr.saturating_add(section.size)
    }) else {
        return Ok(None);
    };
    let start = target.offset.saturating_add(vaddr - target.addr);
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let width = usize::try_from(width).unwrap_or(usize::MAX);
    let Some(slice) = bytes.get(start..start.saturating_add(width)) else {
        return Ok(None);
    };
    if slice.len() < width {
        return Ok(None);
    }
    let mut value: u64 = 0;
    if little {
        for (i, &byte) in slice.iter().enumerate() {
            value |= u64::from(byte) << (8 * i);
        }
    } else {
        for &byte in slice {
            value = (value << 8) | u64::from(byte);
        }
    }
    Ok(Some(if class64 {
        value as i64
    } else {
        i64::from(value as u32 as i32)
    }))
}

fn parse_dynamic(
    bytes: &[u8],
    little: bool,
    class64: bool,
    sections: &[Section],
) -> Result<Vec<DynamicEntry>> {
    let Some(section) = sections.iter().find(|section| section.sec_type == 6) else {
        return Ok(Vec::new());
    };
    let heap = {
        let strtab = sections
            .get(usize::try_from(section.link).unwrap_or(usize::MAX))
            .ok_or_else(|| {
                qerr(format!(
                    ".dynamic section has an out-of-range sh_link {}",
                    section.link
                ))
            })?;
        if strtab.size == 0 {
            &[]
        } else {
            section_bytes(bytes, strtab)?
        }
    };
    let entry_size = if class64 { 16 } else { 8 };
    if section.entsize != 0 && section.entsize != entry_size {
        return err(format!(
            ".dynamic section has entry size {} (expected {entry_size})",
            section.entsize
        ));
    }
    let count = section.size / entry_size;
    let mut entries = Vec::new();
    for i in 0..count {
        let base = table_entry_offset(section.offset, i, entry_size, ".dynamic")?;
        let mut r = Reader::new(bytes, little);
        r.at(base)?;
        let (tag, value) = if class64 {
            (r.u64()? as i64, r.u64()?)
        } else {
            (i64::from(r.u32()? as i32), u64::from(r.u32()?))
        };
        if tag == 0 {
            break; // DT_NULL terminates the table
        }
        // Pointer-valued tags resolve through the linked string table:
        // NEEDED (1), SONAME (14), RPATH (15), RUNPATH (29).
        let name = match tag {
            1 | 14 | 15 | 29 => heap_string(heap, value)?,
            _ => String::new(),
        };
        entries.push(DynamicEntry { tag, value, name });
    }
    Ok(entries)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn be16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_be_bytes());
    }

    fn be32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_be_bytes());
    }

    /// A minimal valid big-endian ELF32 image: header + one NULL section
    /// header. Exercises the endian-aware reader and the 32-bit header
    /// layout without shipping a binary fixture.
    #[test]
    fn parses_big_endian_elf32_header() {
        let mut image = Vec::new();
        image.extend_from_slice(b"\x7fELF");
        image.push(1); // ELF32
        image.push(2); // big-endian
        image.push(1); // EI_VERSION
        image.extend_from_slice(&[0u8; 9]); // OSABI, ABIVERSION, padding
        be16(&mut image, 3); // e_type = ET_DYN
        be16(&mut image, 20); // e_machine = EM_PPC
        be32(&mut image, 1); // e_version
        be32(&mut image, 0x1000); // e_entry
        be32(&mut image, 0); // e_phoff
        be32(&mut image, 52); // e_shoff (right after the header)
        be32(&mut image, 0); // e_flags
        be16(&mut image, 52); // e_ehsize
        be16(&mut image, 0); // e_phentsize
        be16(&mut image, 0); // e_phnum
        be16(&mut image, 40); // e_shentsize
        be16(&mut image, 1); // e_shnum
        be16(&mut image, 0); // e_shstrndx
        assert_eq!(image.len(), 52);
        image.extend_from_slice(&[0u8; 40]); // section 0: NULL header

        let elf = ElfFile::parse_with(
            &image,
            PartMask {
                symbols: true,
                relocations: true,
                dynamic: true,
            },
        )
        .unwrap();
        assert_eq!(elf.class, 1);
        assert!(!elf.little);
        assert_eq!(elf.kind, 3);
        assert_eq!(elf.machine, 20);
        assert_eq!(elf.entry, 0x1000);
        assert_eq!(elf.machine_name(), "powerpc");
        assert_eq!(elf.type_name(), "DYN");
        assert_eq!(elf.sections.len(), 1);
        assert_eq!(elf.sections[0].name, "");
        assert_eq!(elf.sections[0].sec_type, 0);
        assert!(elf.segments.is_empty());
        assert!(elf.symbol_tables.is_empty());
        assert!(elf.relocations.is_empty());
        assert!(elf.dynamic.is_empty());
    }

    #[test]
    fn rejects_non_elf_and_bad_headers() {
        let error = ElfFile::parse_with(
            b"not an elf file",
            PartMask {
                symbols: true,
                relocations: true,
                dynamic: true,
            },
        )
        .unwrap_err();
        assert!(error.0.contains("magic"), "{error:?}");

        let mut bad = b"\x7fELF".to_vec();
        bad.push(3); // invalid class
        bad.extend_from_slice(&[0u8; 60]);
        let error = ElfFile::parse_with(
            &bad,
            PartMask {
                symbols: true,
                relocations: true,
                dynamic: true,
            },
        )
        .unwrap_err();
        assert!(error.0.contains("class"), "{error:?}");

        let mut bad = b"\x7fELF".to_vec();
        bad.push(2); // ELF64
        bad.push(9); // invalid endianness
        bad.extend_from_slice(&[0u8; 60]);
        let error = ElfFile::parse_with(
            &bad,
            PartMask {
                symbols: true,
                relocations: true,
                dynamic: true,
            },
        )
        .unwrap_err();
        assert!(
            error.0.contains("endianness") || error.0.contains("encoding"),
            "{error:?}"
        );
    }
}
