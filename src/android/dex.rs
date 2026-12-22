//! Bounded DEX 035-041 parser for metadata and Dalvik instruction references.
//! Version 041 container files are split into their logical DEX members, each
//! normalised to a standard header at offset 0 and parsed as usual.

use crate::error::{QuarryError, Result, err};

pub const NO_INDEX: u32 = 0xffff_ffff;

#[derive(Debug)]
pub struct Header {
    pub dex_version: String,
    pub checksum: u32,
    pub signature_hex: String,
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
}

#[derive(Debug)]
pub struct Proto {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    pub parameters: Vec<u32>,
}

#[derive(Debug)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: u32,
    pub kind: &'static str,
}

#[derive(Debug)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub kind: &'static str,
    pub code: Option<Code>,
}

#[derive(Debug)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces: Vec<u32>,
    pub source_file_idx: u32,
    pub fields: Vec<EncodedField>,
    pub methods: Vec<EncodedMethod>,
}

#[derive(Debug)]
pub struct Code {
    pub code_off: u32,
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: u16,
    pub debug_info_off: u32,
    pub insns_size: u32,
    pub insns_off: u32,
    pub tries_off: Option<u32>,
    pub handlers_off: Option<u32>,
    pub try_items: Vec<TryItem>,
    pub catch_arms: Vec<CatchArm>,
}

/// The decoded form of one method's code: raw code units plus the
/// instruction walk built from them. Decoded on demand via [`decode_code`] —
/// holding decoded instructions for every method of a large app costs
/// gigabytes of resident memory, while one method's decoded form is tiny.
pub struct DecodedCode {
    pub units: Vec<u16>,
    pub instructions: Vec<Instruction>,
}

/// Read one method's code units from the raw image, without decoding.
fn read_code_units(bytes: &[u8], code: &Code) -> Result<Vec<u16>> {
    (0..code.insns_size as usize)
        .map(|i| u16_at(bytes, code.insns_off as usize + i * 2))
        .collect()
}

/// Decode one method's code units and instructions from the raw image.
pub fn decode_code(bytes: &[u8], code: &Code) -> Result<DecodedCode> {
    let units = read_code_units(bytes, code)?;
    let instructions = decode_instructions(&units)?;
    Ok(DecodedCode {
        units,
        instructions,
    })
}

/// Count one method's instructions with a width-only walk that builds no
/// instruction records. The opcode-count columns need the count alone;
/// the full decode runs only when opcode hex is requested. The walk
/// mirrors [`decode_instructions`] — switch/fill payloads stay excluded.
pub fn count_instructions(bytes: &[u8], code: &Code) -> Result<usize> {
    let units = read_code_units(bytes, code)?;
    let mut pc = 0usize;
    let mut count = 0usize;
    let mut instruction_end = units.len();
    while pc < instruction_end {
        let unit = units[pc];
        let opcode = (unit & 0xff) as u8;
        let width = instruction_width(opcode);
        if pc + width > units.len() {
            return err(format!(
                "truncated Dalvik opcode 0x{opcode:02x} at code unit {pc}"
            ));
        }
        if matches!(opcode, 0x26 | 0x2b | 0x2c) {
            let offset = wide_u32(&units, pc + 1) as i32 as i64;
            let payload = pc as i64 + offset;
            if payload < 0 || payload as usize >= units.len() {
                return err(format!("payload offset out of bounds at code unit {pc}"));
            }
            instruction_end = instruction_end.min(payload as usize);
        }
        pc += width;
        count += 1;
    }
    Ok(count)
}

/// One `try_item`: a protected instruction range and where its catch
/// handlers live inside the code item's encoded_catch_handler_list.
#[derive(Debug, PartialEq)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u32,
    pub handler_off: u32,
}

/// One catch entry of one `encoded_catch_handler`: either a typed catch
/// (`type_idx` set) or the implicit catch-all arm (`type_idx` None).
#[derive(Debug, PartialEq)]
pub struct CatchArm {
    /// Sequence number of the owning handler within the list.
    pub handler_idx: u32,
    /// Byte offset of the owning handler from the list start.
    pub handler_off: u32,
    /// Zero-based catch entry within the handler.
    pub ordinal: u32,
    pub type_idx: Option<u32>,
    /// Handler entry address in 16-bit code units.
    pub addr: u32,
    pub catch_all: bool,
}

/// One emitted position-table entry from a `debug_info_item`: the source line
/// an instruction address maps to, plus the source file it refers to.
#[derive(Debug)]
pub struct DebugLine {
    /// Instruction address in 16-bit code units.
    pub address: u32,
    /// Source line number (never below 1).
    pub line: u32,
    /// String index of the source file; `None` when the class has no source
    /// file and no `DBG_SET_FILE` has run.
    pub source_file_idx: Option<u32>,
}

/// Which flavour of local a [`DebugLocal`] describes.
#[derive(Debug, PartialEq, Clone)]
pub enum DebugLocalKind {
    /// The implicit `this` receiver of an instance method.
    This,
    /// A declared parameter; the payload is its 0-based parameter position.
    Parameter(u32),
    /// A body local introduced by `DBG_START_LOCAL`.
    Local,
}

/// One local variable (parameter, `this`, or body local) over an address
/// range. Name and type are left as metadata indices for the loader to
/// resolve; `descriptor` is pre-filled for `This` and `Parameter`.
#[derive(Debug)]
pub struct DebugLocal {
    pub register: u32,
    pub kind: DebugLocalKind,
    /// String index of the name, or `None` when unnamed. `This` is named by
    /// the loader.
    pub name_idx: Option<u32>,
    /// Type index of a body local's descriptor (`None` for `This`/`Parameter`).
    pub type_idx: Option<u32>,
    /// String index of a signature (`DBG_START_LOCAL_EXTENDED` only).
    pub sig_idx: Option<u32>,
    /// Resolved descriptor for `This` (class) and `Parameter` entries.
    pub descriptor: Option<String>,
    pub start_address: u32,
    pub end_address: u32,
}

#[derive(Debug)]
pub struct Instruction {
    pub pc: usize,
    pub width: usize,
    pub opcode: u8,
    pub references: Vec<Reference>,
    pub number: Option<Number>,
}

#[derive(Debug)]
pub struct Reference {
    pub kind: &'static str,
    pub index: u32,
    pub using_type: Option<&'static str>,
}

#[derive(Debug)]
pub struct Number {
    pub kind: &'static str,
    pub long_value: i64,
    pub double_value: Option<f64>,
}

#[derive(Debug)]
pub struct Dex {
    pub header: Header,
    pub strings: Vec<String>,
    pub types: Vec<u32>,
    pub protos: Vec<Proto>,
    pub fields: Vec<FieldId>,
    pub methods: Vec<MethodId>,
    pub classes: Vec<ClassDef>,
}

impl Dex {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_with_code(bytes, true)
    }

    pub fn parse_with_code(bytes: &[u8], prepare_code: bool) -> Result<Self> {
        let header = parse_header(bytes)?;
        let strings = parse_strings(bytes, u32_at(bytes, 56)?, u32_at(bytes, 60)?)?;
        let types = parse_u32_table(bytes, u32_at(bytes, 64)?, u32_at(bytes, 68)?)?;
        let protos = parse_protos(bytes, u32_at(bytes, 72)?, u32_at(bytes, 76)?)?;
        let fields = parse_fields(bytes, u32_at(bytes, 80)?, u32_at(bytes, 84)?)?;
        let methods = parse_methods(bytes, u32_at(bytes, 88)?, u32_at(bytes, 92)?)?;
        let classes = parse_classes(bytes, u32_at(bytes, 96)?, u32_at(bytes, 100)?, prepare_code)?;
        Ok(Self {
            header,
            strings,
            types,
            protos,
            fields,
            methods,
            classes,
        })
    }

    /// Parse a single large DEX with the string and class work split across
    /// `threads` workers. Identical output to [`Self::parse_with_code`].
    pub fn parse_with_code_parallel(
        bytes: &[u8],
        prepare_code: bool,
        threads: usize,
    ) -> Result<Self> {
        let header = parse_header(bytes)?;
        let strings =
            parse_strings_parallel(bytes, u32_at(bytes, 56)?, u32_at(bytes, 60)?, threads)?;
        let types = parse_u32_table(bytes, u32_at(bytes, 64)?, u32_at(bytes, 68)?)?;
        let protos = parse_protos(bytes, u32_at(bytes, 72)?, u32_at(bytes, 76)?)?;
        let fields = parse_fields(bytes, u32_at(bytes, 80)?, u32_at(bytes, 84)?)?;
        let methods = parse_methods(bytes, u32_at(bytes, 88)?, u32_at(bytes, 92)?)?;
        let classes = parse_classes_parallel(
            bytes,
            u32_at(bytes, 96)?,
            u32_at(bytes, 100)?,
            prepare_code,
            threads,
        )?;
        Ok(Self {
            header,
            strings,
            types,
            protos,
            fields,
            methods,
            classes,
        })
    }

    pub fn type_descriptor(&self, type_idx: u32) -> Result<&str> {
        let string_idx = *self
            .types
            .get(type_idx as usize)
            .ok_or_else(|| QuarryError(format!("type index {type_idx} out of range")))?;
        self.strings
            .get(string_idx as usize)
            .map(String::as_str)
            .ok_or_else(|| QuarryError(format!("string index {string_idx} out of range")))
    }

    pub fn proto(&self, proto_idx: u32) -> Result<&Proto> {
        self.protos
            .get(proto_idx as usize)
            .ok_or_else(|| QuarryError(format!("proto index {proto_idx} out of range")))
    }

    pub fn method_descriptor(&self, method_idx: u32) -> Result<String> {
        let mut buf = Vec::new();
        self.write_method_descriptor(method_idx, &mut buf)?;
        String::from_utf8(buf)
            .map_err(|e| QuarryError(format!("method {method_idx} descriptor: {e}")))
    }

    /// Compose one method's descriptor into `out`. The single source of the
    /// descriptor format: `method_descriptor` wraps it for callers that want
    /// an owned String, and the loader's descriptor arena reuses one buffer
    /// for every method instead of allocating per method.
    pub fn write_method_descriptor(&self, method_idx: u32, out: &mut Vec<u8>) -> Result<()> {
        let method = self
            .methods
            .get(method_idx as usize)
            .ok_or_else(|| QuarryError(format!("method index {method_idx} out of range")))?;
        let proto = self.proto(method.proto_idx as u32)?;
        out.extend_from_slice(self.type_descriptor(method.class_idx as u32)?.as_bytes());
        out.extend_from_slice(b"->");
        out.extend_from_slice(self.string(method.name_idx)?.as_bytes());
        out.push(b'(');
        for idx in &proto.parameters {
            out.extend_from_slice(self.type_descriptor(*idx)?.as_bytes());
        }
        out.push(b')');
        out.extend_from_slice(self.type_descriptor(proto.return_type_idx)?.as_bytes());
        Ok(())
    }

    pub fn field_descriptor(&self, field_idx: u32) -> Result<String> {
        let mut buf = Vec::new();
        self.write_field_descriptor(field_idx, &mut buf)?;
        String::from_utf8(buf)
            .map_err(|e| QuarryError(format!("field {field_idx} descriptor: {e}")))
    }

    /// Compose one field's descriptor into `out` — see
    /// [`Self::write_method_descriptor`] for the arena rationale.
    pub fn write_field_descriptor(&self, field_idx: u32, out: &mut Vec<u8>) -> Result<()> {
        let field = self
            .fields
            .get(field_idx as usize)
            .ok_or_else(|| QuarryError(format!("field index {field_idx} out of range")))?;
        out.extend_from_slice(self.type_descriptor(field.class_idx as u32)?.as_bytes());
        out.extend_from_slice(b"->");
        out.extend_from_slice(self.string(field.name_idx)?.as_bytes());
        out.push(b':');
        out.extend_from_slice(self.type_descriptor(field.type_idx as u32)?.as_bytes());
        Ok(())
    }

    pub fn string(&self, string_idx: u32) -> Result<&str> {
        self.strings
            .get(string_idx as usize)
            .map(String::as_str)
            .ok_or_else(|| QuarryError(format!("string index {string_idx} out of range")))
    }
}

/// DEX table-entry sizes in bytes: every method_id and field_id is 8 bytes,
/// every type_id and string_id 4 bytes, every proto_id 12 bytes.
pub const METHOD_ID_SIZE: u32 = 8;
pub const FIELD_ID_SIZE: u32 = 8;
pub const TYPE_ID_SIZE: u32 = 4;
pub const PROTO_ID_SIZE: u32 = 12;
pub const STRING_ID_SIZE: u32 = 4;

/// The table entry counts a `count(*)` needs, straight from the fixed
/// 112-byte DEX header — no section walk, no full parse. (The header's
/// `*_size` fields are entry counts, not byte sizes.) quarry rejects
/// big-endian DEX at parse time, so the header reads little-endian
/// throughout. Bounds are checked against the file size the header itself
/// declares; a truncated input must not yield plausible counts.
pub struct DexHeaderLite {
    pub file_size: u32,
    pub string_ids_size: u32,
    pub type_ids_size: u32,
    pub proto_ids_size: u32,
    pub field_ids_size: u32,
    pub method_ids_size: u32,
}

impl DexHeaderLite {
    /// Parse from the first 112 bytes of a DEX image (`prefix` may be longer).
    pub fn parse(prefix: &[u8]) -> Result<Self> {
        if prefix.len() < 112 || !prefix.starts_with(b"dex\n") {
            return err("input is not a DEX file");
        }
        let version = &prefix[4..7];
        if !matches!(
            version,
            b"035" | b"036" | b"037" | b"038" | b"039" | b"040" | b"041"
        ) {
            return err("unsupported DEX version");
        }
        let endian_tag = u32_at(prefix, 40)?;
        if endian_tag != 0x1234_5678 {
            return err(format!("unsupported DEX endian tag 0x{endian_tag:08x}"));
        }
        let header = Self {
            file_size: u32_at(prefix, 32)?,
            string_ids_size: u32_at(prefix, 56)?,
            type_ids_size: u32_at(prefix, 64)?,
            proto_ids_size: u32_at(prefix, 72)?,
            field_ids_size: u32_at(prefix, 80)?,
            method_ids_size: u32_at(prefix, 88)?,
        };
        for (offset, count, entry_size) in [
            (u32_at(prefix, 60)?, header.string_ids_size, STRING_ID_SIZE),
            (u32_at(prefix, 68)?, header.type_ids_size, TYPE_ID_SIZE),
            (u32_at(prefix, 76)?, header.proto_ids_size, PROTO_ID_SIZE),
            (u32_at(prefix, 84)?, header.field_ids_size, FIELD_ID_SIZE),
            (u32_at(prefix, 92)?, header.method_ids_size, METHOD_ID_SIZE),
        ] {
            let bytes = count
                .checked_mul(entry_size)
                .ok_or_else(|| QuarryError("DEX section overflow".into()))?;
            let end = offset
                .checked_add(bytes)
                .ok_or_else(|| QuarryError("DEX section overflow".into()))?;
            if end > header.file_size {
                return err("DEX header section exceeds file size");
            }
        }
        Ok(header)
    }
}

fn parse_header(bytes: &[u8]) -> Result<Header> {
    if bytes.len() < 112 || !bytes.starts_with(b"dex\n") {
        return err("input is not a DEX file");
    }
    let dex_version = String::from_utf8_lossy(&bytes[4..7]).into_owned();
    if !matches!(
        dex_version.as_str(),
        "035" | "036" | "037" | "038" | "039" | "040" | "041"
    ) {
        return err(format!("unsupported DEX version {dex_version}"));
    }
    let file_size = u32_at(bytes, 32)?;
    let header_size = u32_at(bytes, 36)?;
    // Version 041 grows the header to 0x78 bytes with the container fields;
    // its file_size is the logical size, never larger than the buffer.
    let min_header = if dex_version == "041" { 0x78 } else { 112 };
    if header_size < min_header || file_size as usize > bytes.len() {
        return err(format!(
            "invalid DEX sizes: header={header_size}, file={file_size}, available={}",
            bytes.len()
        ));
    }
    let header = Header {
        dex_version,
        checksum: u32_at(bytes, 8)?,
        signature_hex: bytes[12..32].iter().map(|b| format!("{b:02x}")).collect(),
        file_size,
        header_size,
        endian_tag: u32_at(bytes, 40)?,
    };
    if header.endian_tag != 0x1234_5678 {
        return err(format!(
            "unsupported DEX endian tag 0x{:08x}",
            header.endian_tag
        ));
    }
    Ok(header)
}

/// Magic of a version 041 DEX container header.
const DEX041_MAGIC: &[u8; 8] = b"dex\n041\0";
/// A version 041 logical header is the 0x70-byte standard header plus the
/// 8 container bytes (`container_size`, `header_offset`).
const DEX041_HEADER_SIZE: usize = 0x78;

/// Whether `bytes` opens with a version 041 container header.
pub fn is_dex041_container(bytes: &[u8]) -> bool {
    bytes.len() >= DEX041_HEADER_SIZE && bytes[..8] == *DEX041_MAGIC
}

/// Split a version 041 container into its logical DEX files.
///
/// Every logical DEX is normalised so its header sits at offset 0 of the
/// returned buffer while the rest of the container stays in place; section
/// offsets are absolute into the container, so the standard parser reads
/// them unchanged. A logical DEX never references bytes before its own
/// header, so overwriting offset 0 for later entries is safe. Non-container
/// input is returned as a single owned copy.
pub fn split_dex_container(bytes: &[u8]) -> Vec<Vec<u8>> {
    if !is_dex041_container(bytes) {
        return vec![bytes.to_vec()];
    }
    let mut offsets = Vec::new();
    let mut off = 0usize;
    while off + DEX041_HEADER_SIZE <= bytes.len() && bytes[off..off + 8] == *DEX041_MAGIC {
        let Ok(file_size) = u32_at(bytes, off + 0x20) else {
            break;
        };
        let file_size = file_size as usize;
        if file_size < DEX041_HEADER_SIZE || off + file_size > bytes.len() {
            break;
        }
        offsets.push(off);
        off += file_size;
    }
    if offsets.is_empty() {
        return vec![bytes.to_vec()];
    }
    offsets
        .into_iter()
        .map(|header_off| {
            if header_off == 0 {
                return bytes.to_vec();
            }
            let mut out = bytes.to_vec();
            out[..DEX041_HEADER_SIZE]
                .copy_from_slice(&bytes[header_off..header_off + DEX041_HEADER_SIZE]);
            out
        })
        .collect()
}

fn decode_string_at(bytes: &[u8], offset: u32, i: u32) -> Result<String> {
    let data_off = u32_at(bytes, offset as usize + i as usize * 4)? as usize;
    let mut reader = Reader::at(bytes, data_off)?;
    let _utf16_len = reader.uleb128()?;
    let start = reader.position;
    let mut end = start;
    while end < bytes.len() && bytes[end] != 0 {
        end += 1;
    }
    if end == bytes.len() {
        return err(format!("unterminated DEX string at 0x{start:x}"));
    }
    Ok(decode_mutf8(&bytes[start..end]))
}

fn parse_strings(bytes: &[u8], count: u32, offset: u32) -> Result<Vec<String>> {
    let mut output = Vec::with_capacity(count as usize);
    for i in 0..count {
        output.push(decode_string_at(bytes, offset, i)?);
    }
    Ok(output)
}

fn parse_strings_parallel(
    bytes: &[u8],
    count: u32,
    offset: u32,
    threads: usize,
) -> Result<Vec<String>> {
    let count = count as usize;
    if threads <= 1 || count < 4096 {
        return parse_strings(bytes, count as u32, offset);
    }
    let range = count.div_ceil(threads.min(count));
    let mut output = Vec::with_capacity(count);
    let scoped: Result<()> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for start in (0..count).step_by(range) {
            let end = range.min(count - start);
            handles.push(scope.spawn(move || -> Result<Vec<String>> {
                (start..start + end)
                    .map(|i| decode_string_at(bytes, offset, i as u32))
                    .collect()
            }));
        }
        for handle in handles {
            output.extend(
                handle
                    .join()
                    .map_err(|_| QuarryError("DEX string worker panicked".into()))??,
            );
        }
        Ok(())
    });
    scoped?;
    Ok(output)
}

fn decode_mutf8(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let first = bytes[i];
        if first & 0x80 == 0 {
            units.push(first as u16);
            i += 1;
        } else if first & 0xe0 == 0xc0 && i + 1 < bytes.len() {
            let second = bytes[i + 1];
            if second & 0xc0 == 0x80 {
                units.push((((first & 0x1f) as u16) << 6) | (second & 0x3f) as u16);
                i += 2;
            } else {
                units.push(0xfffd);
                i += 1;
            }
        } else if first & 0xf0 == 0xe0 && i + 2 < bytes.len() {
            let second = bytes[i + 1];
            let third = bytes[i + 2];
            if second & 0xc0 == 0x80 && third & 0xc0 == 0x80 {
                units.push(
                    (((first & 0x0f) as u16) << 12)
                        | (((second & 0x3f) as u16) << 6)
                        | (third & 0x3f) as u16,
                );
                i += 3;
            } else {
                units.push(0xfffd);
                i += 1;
            }
        } else {
            units.push(0xfffd);
            i += 1;
        }
    }
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn parse_u32_table(bytes: &[u8], count: u32, offset: u32) -> Result<Vec<u32>> {
    (0..count as usize)
        .map(|i| u32_at(bytes, offset as usize + i * 4))
        .collect()
}

fn parse_protos(bytes: &[u8], count: u32, offset: u32) -> Result<Vec<Proto>> {
    let mut output = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let at = offset as usize + i * 12;
        output.push(Proto {
            shorty_idx: u32_at(bytes, at)?,
            return_type_idx: u32_at(bytes, at + 4)?,
            parameters: parse_type_list(bytes, u32_at(bytes, at + 8)?)?,
        });
    }
    Ok(output)
}

fn parse_type_list(bytes: &[u8], offset: u32) -> Result<Vec<u32>> {
    if offset == 0 {
        return Ok(Vec::new());
    }
    let size = u32_at(bytes, offset as usize)? as usize;
    let mut output = Vec::with_capacity(size);
    for i in 0..size {
        output.push(u16_at(bytes, offset as usize + 4 + i * 2)? as u32);
    }
    Ok(output)
}

fn parse_fields(bytes: &[u8], count: u32, offset: u32) -> Result<Vec<FieldId>> {
    let mut output = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let at = offset as usize + i * 8;
        output.push(FieldId {
            class_idx: u16_at(bytes, at)?,
            type_idx: u16_at(bytes, at + 2)?,
            name_idx: u32_at(bytes, at + 4)?,
        });
    }
    Ok(output)
}

fn parse_methods(bytes: &[u8], count: u32, offset: u32) -> Result<Vec<MethodId>> {
    let mut output = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let at = offset as usize + i * 8;
        output.push(MethodId {
            class_idx: u16_at(bytes, at)?,
            proto_idx: u16_at(bytes, at + 2)?,
            name_idx: u32_at(bytes, at + 4)?,
        });
    }
    Ok(output)
}

fn parse_classes(
    bytes: &[u8],
    count: u32,
    offset: u32,
    prepare_code: bool,
) -> Result<Vec<ClassDef>> {
    parse_classes_range(bytes, offset, prepare_code, 0, count as usize)
}

fn parse_classes_range(
    bytes: &[u8],
    offset: u32,
    prepare_code: bool,
    start: usize,
    end: usize,
) -> Result<Vec<ClassDef>> {
    let mut output = Vec::with_capacity(end - start);
    for i in start..end {
        let at = offset as usize + i * 32;
        let class_data_off = u32_at(bytes, at + 24)?;
        let (fields, methods) = parse_class_data(bytes, class_data_off, prepare_code)?;
        output.push(ClassDef {
            class_idx: u32_at(bytes, at)?,
            access_flags: u32_at(bytes, at + 4)?,
            superclass_idx: u32_at(bytes, at + 8)?,
            interfaces: parse_type_list(bytes, u32_at(bytes, at + 12)?)?,
            source_file_idx: u32_at(bytes, at + 16)?,
            fields,
            methods,
        });
    }
    Ok(output)
}

fn parse_classes_parallel(
    bytes: &[u8],
    count: u32,
    offset: u32,
    prepare_code: bool,
    threads: usize,
) -> Result<Vec<ClassDef>> {
    let count = count as usize;
    if threads <= 1 || count < 1024 || !prepare_code {
        return parse_classes(bytes, count as u32, offset, prepare_code);
    }
    let range = count.div_ceil(threads.min(count));
    let mut output = Vec::with_capacity(count);
    let scoped: Result<()> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for start in (0..count).step_by(range) {
            let end = range.min(count - start);
            handles.push(scope.spawn(move || -> Result<Vec<ClassDef>> {
                parse_classes_range(bytes, offset, prepare_code, start, start + end)
            }));
        }
        for handle in handles {
            output.extend(
                handle
                    .join()
                    .map_err(|_| QuarryError("DEX class parse worker panicked".into()))??,
            );
        }
        Ok(())
    });
    scoped?;
    Ok(output)
}

fn parse_class_data(
    bytes: &[u8],
    offset: u32,
    prepare_code: bool,
) -> Result<(Vec<EncodedField>, Vec<EncodedMethod>)> {
    if offset == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut reader = Reader::at(bytes, offset as usize)?;
    let static_count = reader.uleb128()? as usize;
    let instance_count = reader.uleb128()? as usize;
    let direct_count = reader.uleb128()? as usize;
    let virtual_count = reader.uleb128()? as usize;
    let mut fields = Vec::with_capacity(static_count + instance_count);
    for (count, kind) in [(static_count, "static"), (instance_count, "instance")] {
        let mut index = 0u32;
        for _ in 0..count {
            index = index
                .checked_add(reader.uleb128()?)
                .ok_or_else(|| QuarryError("field index overflow".into()))?;
            let access_flags = reader.uleb128()?;
            fields.push(EncodedField {
                field_idx: index,
                access_flags,
                kind,
            });
        }
    }
    let mut methods = Vec::with_capacity(direct_count + virtual_count);
    for (count, kind) in [(direct_count, "direct"), (virtual_count, "virtual")] {
        let mut index = 0u32;
        for _ in 0..count {
            index = index
                .checked_add(reader.uleb128()?)
                .ok_or_else(|| QuarryError("method index overflow".into()))?;
            let access_flags = reader.uleb128()?;
            let code_off = reader.uleb128()?;
            let code = if code_off == 0 || !prepare_code {
                None
            } else {
                Some(parse_code(bytes, code_off)?)
            };
            methods.push(EncodedMethod {
                method_idx: index,
                access_flags,
                kind,
                code,
            });
        }
    }
    Ok((fields, methods))
}

fn parse_code(bytes: &[u8], code_off: u32) -> Result<Code> {
    let at = code_off as usize;
    let insns_size = u32_at(bytes, at + 12)?;
    let insns_off = at
        .checked_add(16)
        .ok_or_else(|| QuarryError("code offset overflow".into()))? as u32;
    let tries_size = u16_at(bytes, at + 6)?;
    let tries_off =
        (tries_size > 0).then(|| ((insns_off as usize + insns_size as usize * 2 + 3) & !3) as u32);
    let handlers_off = tries_off.map(|off| off + tries_size as u32 * 8);
    let (try_items, catch_arms) = match (tries_off, handlers_off) {
        (Some(tries), Some(handlers)) => parse_try_catch(bytes, tries, handlers, tries_size)?,
        _ => (Vec::new(), Vec::new()),
    };
    Ok(Code {
        code_off,
        registers_size: u16_at(bytes, at)?,
        ins_size: u16_at(bytes, at + 2)?,
        outs_size: u16_at(bytes, at + 4)?,
        tries_size,
        debug_info_off: u32_at(bytes, at + 8)?,
        insns_size,
        insns_off,
        tries_off,
        handlers_off,
        try_items,
        catch_arms,
    })
}

/// Decodes a code item's `debug_info_item`: a DWARF3-style state machine that
/// emits a position table (address → line → source file) plus local-variable
/// info. Mirrors ART's `DexFile::DecodeDebugLocalInfo`.
///
/// `param_descriptors` holds the method's declared parameter type descriptors
/// (they size the parameter registers: `D`/`J` occupy two). `default_source_file_idx`
/// is the owning class's `source_file_idx`, the state machine's initial source
/// file. Names/types stay as metadata indices for the loader to resolve; the
/// `This` and `Parameter` descriptors are filled in here.
pub fn decode_debug_info(
    bytes: &[u8],
    code: &Code,
    is_static: bool,
    class_descriptor: &str,
    param_descriptors: &[String],
    default_source_file_idx: Option<u32>,
) -> Result<(Vec<DebugLine>, Vec<DebugLocal>)> {
    let registers_size = code.registers_size;
    let ins_size = code.ins_size;
    let insns_size = code.insns_size;
    let mut reader = Reader::at(bytes, code.debug_info_off as usize)?;
    let mut lines: Vec<DebugLine> = Vec::new();
    let mut locals: Vec<DebugLocal> = Vec::new();

    struct Live {
        name_idx: Option<u32>,
        type_idx: Option<u32>,
        sig_idx: Option<u32>,
        descriptor: Option<String>,
        kind: DebugLocalKind,
        start: u32,
        is_live: bool,
    }
    let nregs = registers_size as usize;
    let mut live: Vec<Live> = (0..nregs)
        .map(|_| Live {
            name_idx: None,
            type_idx: None,
            sig_idx: None,
            descriptor: None,
            kind: DebugLocalKind::Local,
            start: 0,
            is_live: false,
        })
        .collect();

    // --- sequence header: initial line, then one name index per parameter ---
    let mut line = reader.uleb128()? as i64;
    let parameters_size = reader.uleb128()? as usize;
    let mut param_names = Vec::with_capacity(parameters_size);
    for _ in 0..parameters_size {
        param_names.push(reader.uleb128p1()?);
    }

    // Seed `this` and the parameter locals (ART: live from address 0).
    let mut arg_reg = nregs.saturating_sub(ins_size as usize);
    if !is_static && arg_reg < nregs {
        live[arg_reg] = Live {
            name_idx: None,
            type_idx: None,
            sig_idx: None,
            descriptor: Some(class_descriptor.to_string()),
            kind: DebugLocalKind::This,
            start: 0,
            is_live: true,
        };
        arg_reg += 1;
    }
    for (i, name) in param_names.iter().enumerate() {
        let Some(descriptor) = param_descriptors.get(i) else {
            break;
        };
        if arg_reg >= nregs {
            break;
        }
        live[arg_reg] = Live {
            name_idx: (*name != -1).then_some(*name as u32),
            type_idx: None,
            sig_idx: None,
            descriptor: Some(descriptor.clone()),
            kind: DebugLocalKind::Parameter(i as u32),
            start: 0,
            is_live: true,
        };
        arg_reg += if descriptor.starts_with('D') || descriptor.starts_with('J') {
            2
        } else {
            1
        };
    }

    let mut address: u32 = 0;
    let mut source_file_idx = default_source_file_idx;
    macro_rules! emit {
        ($reg:expr, $end:expr) => {
            locals.push(DebugLocal {
                register: $reg as u32,
                kind: live[$reg].kind.clone(),
                name_idx: live[$reg].name_idx,
                type_idx: live[$reg].type_idx,
                sig_idx: live[$reg].sig_idx,
                descriptor: live[$reg].descriptor.clone(),
                start_address: live[$reg].start,
                end_address: $end,
            })
        };
    }

    loop {
        let opcode = reader.byte()?;
        match opcode {
            0x00 => {
                // DBG_END_SEQUENCE: close every live local at the method end.
                for reg in 0..nregs {
                    if live[reg].is_live {
                        emit!(reg, insns_size);
                    }
                }
                break;
            }
            0x01 => address = address.wrapping_add(reader.uleb128()?), // ADVANCE_PC
            0x02 => {
                // ADVANCE_LINE
                line = (line + reader.sleb128()?).max(1);
            }
            0x03 | 0x04 => {
                // START_LOCAL[_EXTENDED]
                let reg = reader.uleb128()? as usize;
                if reg >= nregs {
                    return err(format!("debug-info local register {reg} out of range"));
                }
                let name_idx = reader.uleb128p1()?;
                let type_idx = reader.uleb128p1()?;
                let sig_idx = if opcode == 0x04 {
                    reader.uleb128p1()?
                } else {
                    -1
                };
                // Replace a live local; ART skips the zero-length range d8
                // leaves for null generic parameters (b/297843934).
                if live[reg].is_live && address != 0 {
                    emit!(reg, address);
                }
                live[reg] = Live {
                    name_idx: (name_idx != -1).then_some(name_idx as u32),
                    type_idx: (type_idx != -1).then_some(type_idx as u32),
                    sig_idx: (sig_idx != -1).then_some(sig_idx as u32),
                    descriptor: None,
                    kind: DebugLocalKind::Local,
                    start: address,
                    is_live: true,
                };
            }
            0x05 => {
                // END_LOCAL
                let reg = reader.uleb128()? as usize;
                if reg >= nregs {
                    return err(format!("debug-info local register {reg} out of range"));
                }
                if live[reg].is_live {
                    emit!(reg, address);
                    live[reg].is_live = false;
                }
            }
            0x06 => {
                // RESTART_LOCAL: reuse the slot's last name/type.
                let reg = reader.uleb128()? as usize;
                if reg >= nregs {
                    return err(format!("debug-info local register {reg} out of range"));
                }
                if !live[reg].is_live {
                    live[reg].start = address;
                    live[reg].is_live = true;
                }
            }
            0x07 | 0x08 => {} // SET_PROLOGUE_END / SET_EPILOGUE_BEGIN
            0x09 => {
                // SET_FILE
                let name = reader.uleb128p1()?;
                source_file_idx = (name != -1).then_some(name as u32);
            }
            special => {
                // 0x0a..=0xff: advance line and address, emit a position.
                let adjusted = (special - 0x0a) as i64;
                line = (line - 4 + adjusted % 15).max(1);
                address = address.wrapping_add((adjusted / 15) as u32);
                lines.push(DebugLine {
                    address,
                    line: line as u32,
                    source_file_idx,
                });
            }
        }
    }

    Ok((lines, locals))
}

/// Parses a code item's `try_item` array and its `encoded_catch_handler_list`.
///
/// Wire format (Android dex-format spec): each try_item is 8 bytes —
/// u32 start_addr, u16 insn_count, u16 handler_off (verified byte-level
/// against real APKs and the dexsql oracle). The handler list starts with a
/// uleb128 entry count; each handler is an sleb128 type count whose absolute
/// value pairs with (uleb128 type_idx, uleb128 addr) entries, and a
/// non-positive count is followed by a uleb128 catch-all address.
fn parse_try_catch(
    bytes: &[u8],
    tries_off: u32,
    handlers_off: u32,
    tries_size: u16,
) -> Result<(Vec<TryItem>, Vec<CatchArm>)> {
    let mut try_items = Vec::with_capacity(tries_size as usize);
    for index in 0..tries_size {
        let at = tries_off as usize + index as usize * 8;
        try_items.push(TryItem {
            start_addr: u32_at(bytes, at)?,
            insn_count: u16_at(bytes, at + 4)? as u32,
            handler_off: u16_at(bytes, at + 6)? as u32,
        });
    }
    let list_base = handlers_off as usize;
    let mut reader = Reader::at(bytes, list_base)?;
    let handlers = reader.uleb128()?;
    let mut catch_arms = Vec::new();
    for handler_idx in 0..handlers {
        // Offsets are relative to the handler list, matching try_item's
        // handler_off coordinate system.
        let handler_off = (reader.position - list_base) as u32;
        let size = reader.sleb128()?;
        let typed = size.unsigned_abs();
        for ordinal in 0..typed {
            let type_idx = reader.uleb128()?;
            let addr = reader.uleb128()?;
            catch_arms.push(CatchArm {
                handler_idx,
                handler_off,
                ordinal: ordinal as u32,
                type_idx: Some(type_idx),
                addr,
                catch_all: false,
            });
        }
        if size <= 0 {
            let addr = reader.uleb128()?;
            catch_arms.push(CatchArm {
                handler_idx,
                handler_off,
                ordinal: typed as u32,
                type_idx: None,
                addr,
                catch_all: true,
            });
        }
    }
    Ok((try_items, catch_arms))
}

fn decode_instructions(units: &[u16]) -> Result<Vec<Instruction>> {
    let mut output = Vec::new();
    let mut pc = 0usize;
    // Switch/fill-array payloads live in a region after the instruction
    // stream; the earliest referenced payload address ends the walk.
    let mut instruction_end = units.len();
    while pc < instruction_end {
        let unit = units[pc];
        let opcode = (unit & 0xff) as u8;
        let width = instruction_width(opcode);
        if pc + width > units.len() {
            return err(format!(
                "truncated Dalvik opcode 0x{opcode:02x} at code unit {pc}"
            ));
        }
        if matches!(opcode, 0x26 | 0x2b | 0x2c) {
            // fill-array-data / packed-switch / sparse-switch reference a
            // payload placed after the instruction stream; never decode the
            // payload region itself as instructions. The smali renderer
            // re-derives payloads from the unit stream.
            let offset = wide_u32(units, pc + 1) as i32 as i64;
            let payload = pc as i64 + offset;
            if payload < 0 || payload as usize >= units.len() {
                return err(format!("payload offset out of bounds at code unit {pc}"));
            }
            instruction_end = instruction_end.min(payload as usize);
            output.push(Instruction {
                pc,
                width,
                opcode,
                references: Vec::new(),
                number: None,
            });
            pc += width;
            continue;
        }
        let mut references = Vec::new();
        let reference = |kind, index, using_type| Reference {
            kind,
            index,
            using_type,
        };
        match opcode {
            0x1a => references.push(reference("string", units[pc + 1] as u32, None)),
            0x1b => references.push(reference("string", wide_u32(units, pc + 1), None)),
            0x1c | 0x1f | 0x20 | 0x22 | 0x23 | 0x24 | 0x25 => {
                references.push(reference("type", units[pc + 1] as u32, None))
            }
            0x52..=0x58 | 0x60..=0x66 => {
                references.push(reference("field", units[pc + 1] as u32, Some("get")))
            }
            0x59..=0x5f | 0x67..=0x6d => {
                references.push(reference("field", units[pc + 1] as u32, Some("put")))
            }
            0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => {
                references.push(reference("method", units[pc + 1] as u32, None));
                if matches!(opcode, 0xfa | 0xfb) {
                    references.push(reference("proto", units[pc + 3] as u32, None));
                }
            }
            0xfc | 0xfd => references.push(reference("call_site", units[pc + 1] as u32, None)),
            0xfe => references.push(reference("method_handle", units[pc + 1] as u32, None)),
            0xff => references.push(reference("proto", units[pc + 1] as u32, None)),
            _ => {}
        }
        let number = decode_number(units, pc, opcode);
        output.push(Instruction {
            pc,
            width,
            opcode,
            references,
            number,
        });
        pc += width;
    }
    Ok(output)
}

fn instruction_width(opcode: u8) -> usize {
    match opcode {
        0x02
        | 0x05
        | 0x08
        | 0x13
        | 0x15
        | 0x16
        | 0x19
        | 0x1a
        | 0x1c
        | 0x1f
        | 0x20
        | 0x22
        | 0x23
        | 0x29
        | 0x2d..=0x3d
        | 0x44..=0x6d
        | 0x90..=0xaf
        | 0xd0..=0xe2
        | 0xfe
        | 0xff => 2,
        0x03
        | 0x06
        | 0x09
        | 0x14
        | 0x17
        | 0x1b
        | 0x24..=0x26
        | 0x2a..=0x2c
        | 0x6e..=0x72
        | 0x74..=0x78
        | 0xfc
        | 0xfd => 3,
        0x18 => 5,
        0xfa | 0xfb => 4,
        _ => 1,
    }
}

fn wide_u32(units: &[u16], at: usize) -> u32 {
    units[at] as u32 | ((units[at + 1] as u32) << 16)
}

fn wide_u64(units: &[u16], at: usize) -> u64 {
    (0..4).fold(0u64, |value, i| {
        value | ((units[at + i] as u64) << (i * 16))
    })
}

fn decode_number(units: &[u16], pc: usize, opcode: u8) -> Option<Number> {
    let make = |kind, value: i64| Number {
        kind,
        long_value: value,
        double_value: (!matches!(kind, "byte" | "short")).then_some(value as f64),
    };
    match opcode {
        0x12 => {
            let raw = ((units[pc] >> 12) & 0xf) as i64;
            Some(make("byte", if raw & 8 != 0 { raw - 16 } else { raw }))
        }
        0x13 => Some(make("short", units[pc + 1] as i16 as i64)),
        0x14 => Some(make("int", wide_u32(units, pc + 1) as i32 as i64)),
        // Unsigned shift + wrapping cast spells out the intended 32-bit
        // pattern; a signed `<<` would rely on truncation semantics.
        0x15 => Some(make("int", ((units[pc + 1] as u32) << 16) as i32 as i64)),
        0x16 => Some(make("long", units[pc + 1] as i16 as i64)),
        0x17 => Some(make("long", wide_u32(units, pc + 1) as i32 as i64)),
        0x18 => Some(make("long", wide_u64(units, pc + 1) as i64)),
        0x19 => Some(make("long", ((units[pc + 1] as u64) << 48) as i64)),
        0xd0..=0xd7 => Some(make("short", units[pc + 1] as i16 as i64)),
        // lit8 immediate lives in the high byte of unit 1, not unit 0.
        0xd8..=0xe2 => Some(make("byte", (units[pc + 1] >> 8) as i8 as i64)),
        _ => None,
    }
}

pub fn opcode_summary(bytes: &[u8], code: Option<&Code>) -> Result<(u32, String)> {
    match code {
        Some(code) => {
            let decoded = decode_code(bytes, code)?;
            Ok((
                decoded.instructions.len() as u32,
                decoded
                    .instructions
                    .iter()
                    .map(|i| format!("{:02X}", i.opcode))
                    .collect::<Vec<_>>()
                    .join(" "),
            ))
        }
        None => Ok((0, String::new())),
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| QuarryError(format!("truncated DEX u16 at 0x{offset:x}")))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| QuarryError(format!("truncated DEX u32 at 0x{offset:x}")))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn at(bytes: &'a [u8], position: usize) -> Result<Self> {
        if position >= bytes.len() {
            return err(format!("DEX offset 0x{position:x} is out of bounds"));
        }
        Ok(Self { bytes, position })
    }

    fn uleb128(&mut self) -> Result<u32> {
        let mut result = 0u32;
        for shift in (0..=28).step_by(7) {
            let byte = *self
                .bytes
                .get(self.position)
                .ok_or_else(|| QuarryError("truncated ULEB128".into()))?;
            self.position += 1;
            result |= ((byte & 0x7f) as u32) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        err("invalid ULEB128 longer than five bytes")
    }

    fn sleb128(&mut self) -> Result<i64> {
        let mut result: i64 = 0;
        for shift in (0..=63).step_by(7) {
            let byte = *self
                .bytes
                .get(self.position)
                .ok_or_else(|| QuarryError("truncated SLEB128".into()))?;
            self.position += 1;
            result |= ((byte & 0x7f) as i64) << shift;
            if byte & 0x80 == 0 {
                if shift + 7 < 64 && byte & 0x40 != 0 {
                    result |= -1i64 << (shift + 7);
                }
                return Ok(result);
            }
        }
        err("invalid SLEB128 longer than ten bytes")
    }

    /// One raw byte, used for debug-info state-machine opcodes.
    fn byte(&mut self) -> Result<u8> {
        let byte = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| QuarryError("truncated debug-info byte".into()))?;
        self.position += 1;
        Ok(byte)
    }

    /// `uleb128p1`: the stored value is the signed value plus one, so a
    /// single zero byte encodes `-1` (NO_INDEX). Returns the decoded signed
    /// value; `-1` means "absent".
    fn uleb128p1(&mut self) -> Result<i64> {
        Ok(self.uleb128()? as i64 - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutf8_handles_nul_and_surrogates() {
        assert_eq!(decode_mutf8(&[b'a', 0xc0, 0x80, b'b']), "a\0b");
        assert_eq!(decode_mutf8(&[0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]), "😀");
    }

    #[test]
    fn header_lite_counts_match_full_parse() {
        // The header-only counts the lazy loader trusts for count(*) must
        // equal what the full parse produces.
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/minimal.dex",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let lite = DexHeaderLite::parse(&bytes).unwrap();
        let dex = Dex::parse(&bytes).unwrap();
        assert_eq!(
            usize::try_from(lite.method_ids_size).unwrap(),
            dex.methods.len()
        );
        assert_eq!(
            usize::try_from(lite.field_ids_size).unwrap(),
            dex.fields.len()
        );
        assert_eq!(
            usize::try_from(lite.type_ids_size).unwrap(),
            dex.types.len()
        );
        assert_eq!(
            usize::try_from(lite.proto_ids_size).unwrap(),
            dex.protos.len()
        );
        assert_eq!(
            usize::try_from(lite.string_ids_size).unwrap(),
            dex.strings.len()
        );
    }

    #[test]
    fn header_lite_rejects_short_and_foreign_prefixes() {
        assert!(DexHeaderLite::parse(b"dex\n035\x00").is_err());
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/minimal.dex",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        assert!(DexHeaderLite::parse(&bytes[..111]).is_err());
    }

    #[test]
    fn widths_cover_real_dalvik_families() {
        assert_eq!(instruction_width(0x14), 3);
        assert_eq!(instruction_width(0x18), 5);
        assert_eq!(instruction_width(0x6e), 3);
        assert_eq!(instruction_width(0xfa), 4);
        assert_eq!(instruction_width(0xd8), 2);
    }

    #[test]
    fn numbers_are_sign_extended() {
        let units = [0xf012, 0xffff];
        let number = decode_number(&units, 0, 0x12).unwrap();
        assert_eq!(number.long_value, -1);
        let number = decode_number(&units, 0, 0x13).unwrap();
        assert_eq!(number.long_value, -1);
        // high16 with the sign bit set must not overflow the shift.
        let number = decode_number(&units, 0, 0x15).unwrap();
        assert_eq!(number.long_value, -65536);
        let number = decode_number(&units, 0, 0x19).unwrap();
        assert_eq!(number.long_value, -281474976710656);
    }

    #[test]
    fn parses_try_items_and_catch_handlers() {
        // Synthetic code_item: two nop instruction units, two try ranges,
        // and a handler list holding one typed catch plus one handler with
        // a typed catch and a catch-all (sleb128 -1).
        let mut bytes = vec![0u8; 44];
        bytes[0..2].copy_from_slice(&2u16.to_le_bytes()); // registers_size
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes()); // ins_size
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes()); // outs_size
        bytes[6..8].copy_from_slice(&2u16.to_le_bytes()); // tries_size
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes()); // insns_size
        // insns live at 16..20 (zero units are nops); tries start at 20.
        // try_item layout (dex-format spec): u32 start, u16 count, u16 handler.
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes()); // start_addr
        bytes[24..26].copy_from_slice(&2u16.to_le_bytes()); // insn_count
        bytes[26..28].copy_from_slice(&0u16.to_le_bytes()); // handler_off
        bytes[28..32].copy_from_slice(&0u32.to_le_bytes()); // start_addr
        bytes[32..34].copy_from_slice(&2u16.to_le_bytes()); // insn_count
        bytes[34..36].copy_from_slice(&4u16.to_le_bytes()); // handler_off -> handler 1
        // Handler list at 36: two handlers.
        bytes[36] = 2; // uleb128: handler entry count
        bytes[37] = 1; // handler 0: sleb128 1 typed catch
        bytes[38] = 3; // type_idx 3
        bytes[39] = 10; // addr 10
        bytes[40] = 0x7f; // handler 1: sleb128 -1 (typed catch + catch-all)
        bytes[41] = 7; // type_idx 7
        bytes[42] = 20; // addr 20
        bytes[43] = 30; // catch-all addr 30
        let code = parse_code(&bytes, 0).unwrap();
        assert_eq!(
            code.try_items,
            vec![
                TryItem {
                    start_addr: 0,
                    insn_count: 2,
                    handler_off: 0,
                },
                TryItem {
                    start_addr: 0,
                    insn_count: 2,
                    handler_off: 4,
                },
            ]
        );
        assert_eq!(code.catch_arms.len(), 3);
        assert_eq!(code.catch_arms[0].handler_idx, 0);
        assert_eq!(code.catch_arms[0].handler_off, 1);
        assert_eq!(code.catch_arms[0].type_idx, Some(3));
        assert_eq!(code.catch_arms[0].addr, 10);
        assert!(!code.catch_arms[0].catch_all);
        assert_eq!(code.catch_arms[1].handler_idx, 1);
        assert_eq!(code.catch_arms[1].handler_off, 4);
        assert_eq!(code.catch_arms[1].type_idx, Some(7));
        assert_eq!(code.catch_arms[1].addr, 20);
        assert_eq!(code.catch_arms[2].handler_idx, 1);
        assert_eq!(code.catch_arms[2].ordinal, 1);
        assert_eq!(code.catch_arms[2].type_idx, None);
        assert_eq!(code.catch_arms[2].addr, 30);
        assert!(code.catch_arms[2].catch_all);
    }

    #[test]
    fn stops_instruction_walk_at_payload_region() {
        // Payload immediately after the switch: only the switch decodes.
        let mut units = vec![0x002b, 0x0003, 0x0000];
        units.extend_from_slice(&[0x0100, 0x0002]);
        units.extend_from_slice(&[0x0001, 0x0000]);
        units.extend_from_slice(&[0x000a, 0x0000, 0x0014, 0x0000]);
        units.push(0x0e0e);
        let instructions = decode_instructions(&units).unwrap();
        assert_eq!(instructions.len(), 1);
        assert_eq!(
            (
                instructions[0].pc,
                instructions[0].width,
                instructions[0].opcode
            ),
            (0, 3, 0x2b)
        );

        // Payload placed after further real instructions: the walk covers
        // the instructions and stops at the payload region.
        let mut units = vec![0x002b, 0x0005, 0x0000];
        units.extend_from_slice(&[0x0e0e, 0x0e0e]);
        units.extend_from_slice(&[0x0100, 0x0002]);
        units.extend_from_slice(&[0x0001, 0x0000]);
        units.extend_from_slice(&[0x000a, 0x0000, 0x0014, 0x0000]);
        let instructions = decode_instructions(&units).unwrap();
        assert_eq!(instructions.len(), 3);
        assert_eq!(instructions[1].pc, 3);
        assert_eq!(instructions[2].pc, 4);

        // sparse-switch and fill-array-data behave the same.
        let mut units = vec![0x002c, 0x0003, 0x0000];
        units.extend_from_slice(&[0x0200, 0x0001]);
        units.extend_from_slice(&[0x0007, 0x0000]);
        units.extend_from_slice(&[0x000e, 0x0000]);
        assert_eq!(decode_instructions(&units).unwrap().len(), 1);

        let mut units = vec![0x0026, 0x0003, 0x0000];
        units.extend_from_slice(&[0x0300, 0x0002]);
        units.extend_from_slice(&[0x0002, 0x0000]);
        units.extend_from_slice(&[0x0001, 0x0002]);
        assert_eq!(decode_instructions(&units).unwrap().len(), 1);
    }

    #[test]
    fn splits_dex041_containers() {
        let read = |name: &str| {
            std::fs::read(format!(
                "{}/tests/fixtures/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };

        // A non-container DEX passes through as a single owned copy.
        let plain = read("iface035.dex");
        assert!(!is_dex041_container(&plain));
        assert_eq!(split_dex_container(&plain), vec![plain]);

        // A single-logical-DEX container stays one piece.
        let single = read("iface041.dex");
        assert!(is_dex041_container(&single));
        let parts = split_dex_container(&single);
        assert_eq!(parts.len(), 1);
        assert_eq!(&parts[0][..8], b"dex\n041\0");

        // A two-logical-DEX container splits in two; each normalised piece
        // parses as a standard DEX carrying the interface's two methods.
        let multi = read("multi041.dex");
        let parts = split_dex_container(&multi);
        assert_eq!(parts.len(), 2);
        for part in &parts {
            let dex = Dex::parse(part).unwrap();
            assert_eq!(dex.methods.len(), 2);
            assert_eq!(dex.header.dex_version, "041");
        }
        // The later piece's header is copied to offset 0, yet its
        // header_offset field still records its original position.
        assert_eq!(u32_at(&parts[1], 0x74).unwrap(), 648);

        // Empty and truncated input degrades to a single piece, never panics.
        assert_eq!(split_dex_container(b""), vec![Vec::new()]);
        let short = b"dex\n041\0".to_vec();
        assert_eq!(split_dex_container(&short), vec![short]);
    }
}
