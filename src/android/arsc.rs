//! `resources.arsc` (ResTable) parser.
//!
//! A resource table is a tree of chunks: a table header, one or more packages,
//! and within each package the type/key string pools plus one `ResTable_type`
//! chunk per (type, configuration). This parses the structure and renders each
//! entry's `Res_value` the way `aapt2 dump resources` does, so agents can
//! resolve the `0x7fXXYYYY` identifiers that show up all over DEX code.
//!
//! Chunk headers are `{u16 type, u16 headerSize, u32 size}` (type first).

use crate::error::{QuarryError, Result, err};

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
/// `ResTable_type::NO_ENTRY` — an entry index with no resource.
const NO_ENTRY: u32 = 0xFFFF_FFFF;

/// One parsed resource table.
#[derive(Debug)]
pub struct Arsc {
    pub packages: Vec<ArscPackage>,
}

#[derive(Debug)]
pub struct ArscPackage {
    /// Package id (the high byte of a resource identifier, e.g. `0x7f`).
    pub id: u8,
    pub name: String,
    pub types: Vec<ArscType>,
}

#[derive(Debug)]
pub struct ArscType {
    /// Type id (1-based; the second byte of a resource identifier).
    pub id: u8,
    pub name: String,
    /// Entries of the first (default) configuration, in entry-index order.
    pub entries: Vec<ArscEntry>,
}

#[derive(Debug)]
pub struct ArscEntry {
    /// Full resource identifier, e.g. `0x7f010000` (package/type/entry index).
    pub resource_id: u32,
    pub name: String,
    pub value: ArscValue,
}

#[derive(Debug)]
pub struct ArscValue {
    /// `Res_value::dataType` (see the ECMA/Android Res_value enum).
    pub data_type: u8,
    /// Raw `Res_value::data`.
    pub data: u32,
    /// Rendered form, matching `aapt2 dump resources` conventions.
    pub rendered: String,
}

/// A string pool decoded on demand from the backing file bytes.
struct StringPool<'a> {
    bytes: &'a [u8],
    /// Offset of the u32 index array.
    offsets: usize,
    count: usize,
    /// Absolute offset of the string data block.
    strings: usize,
    utf8: bool,
}

impl<'a> StringPool<'a> {
    fn new(bytes: &'a [u8], chunk: usize) -> Result<Self> {
        let (ty, header_size) = chunk_head(bytes, chunk)?;
        if ty != RES_STRING_POOL_TYPE {
            return err(format!(
                "expected a string pool at {chunk:#x}, got type {ty:#x}"
            ));
        }
        let string_count = u32_at(bytes, chunk + 8)? as usize;
        let flags = u32_at(bytes, chunk + 16)?;
        let strings_start = u32_at(bytes, chunk + 20)? as usize;
        Ok(Self {
            bytes,
            offsets: chunk + header_size,
            count: string_count,
            strings: chunk + strings_start,
            utf8: flags & 0x100 != 0,
        })
    }

    fn get(&self, index: usize) -> Result<String> {
        if index >= self.count {
            return err(format!("string index {index} out of range"));
        }
        let rel = u32_at(self.bytes, self.offsets + index * 4)? as usize;
        let mut at = self.strings + rel;
        if self.utf8 {
            // Two encoded lengths: UTF-16 character count, then UTF-8 byte count.
            let _chars = decode_len8(self.bytes, &mut at)?;
            let bytes = decode_len8(self.bytes, &mut at)? as usize;
            let end = at + bytes;
            if end > self.bytes.len() {
                return err("string runs past the end of the pool");
            }
            let text = std::str::from_utf8(&self.bytes[at..end])
                .map(|s| s.to_string())
                .unwrap_or_else(|_| String::from_utf8_lossy(&self.bytes[at..end]).into_owned());
            Ok(text)
        } else {
            let chars = decode_len16(self.bytes, &mut at)? as usize;
            let end = at + chars * 2;
            if end > self.bytes.len() {
                return err("string runs past the end of the pool");
            }
            let units = u16_slice(&self.bytes[at..end])
                .ok_or_else(|| QuarryError("odd UTF-16 string".to_string()))?;
            let mut text = String::new();
            for unit in units {
                text.push(char::from_u32(unit as u32).unwrap_or('\u{fffd}'));
            }
            Ok(text)
        }
    }
}

/// Read a 16-bit chunk `{type, headerSize}` and 32-bit `size`.
fn chunk_head(bytes: &[u8], at: usize) -> Result<(u16, usize)> {
    let ty = u16_at(bytes, at)?;
    let header_size = u16_at(bytes, at + 2)? as usize;
    Ok((ty, header_size))
}

fn chunk_size(bytes: &[u8], at: usize) -> Result<u32> {
    u32_at(bytes, at + 4)
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    bytes
        .get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| QuarryError(format!("read past end of file at {at:#x}")))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| QuarryError(format!("read past end of file at {at:#x}")))
}

fn u16_slice(slice: &[u8]) -> Option<Vec<u16>> {
    if slice.len() % 2 != 0 {
        return None;
    }
    Some(
        slice
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect(),
    )
}

/// Variable-length pool length: one byte, or two when the first has bit 0x80.
fn decode_len8(bytes: &[u8], at: &mut usize) -> Result<u32> {
    let first = *bytes
        .get(*at)
        .ok_or_else(|| QuarryError("truncated pool length".to_string()))?;
    *at += 1;
    if first & 0x80 != 0 {
        let second = *bytes
            .get(*at)
            .ok_or_else(|| QuarryError("truncated pool length".to_string()))?;
        *at += 1;
        Ok((((first & 0x7f) as u32) << 8) | second as u32)
    } else {
        Ok(first as u32)
    }
}

/// UTF-16 pool length: one u16, or two when the first has bit 0x8000.
fn decode_len16(bytes: &[u8], at: &mut usize) -> Result<u32> {
    let first = u16_at(bytes, *at)?;
    *at += 2;
    if first & 0x8000 != 0 {
        let second = u16_at(bytes, *at)?;
        *at += 2;
        Ok((((first & 0x7fff) as u32) << 16) | second as u32)
    } else {
        Ok(first as u32)
    }
}

impl Arsc {
    /// Parse a whole `resources.arsc` image.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 12 {
            return err("resources.arsc is too small");
        }
        let (ty, header_size) = chunk_head(bytes, 0)?;
        if ty != RES_TABLE_TYPE {
            return err(format!("not a resource table: chunk type {ty:#x}"));
        }
        let table_size = chunk_size(bytes, 0)? as usize;
        if table_size > bytes.len() {
            return err("resource table extends past the end of the file");
        }
        let _package_count = u32_at(bytes, 8)?;

        // The global value pool sits right after the table header.
        let mut at = header_size;
        let value_pool = {
            let (pty, _) = chunk_head(bytes, at)?;
            if pty != RES_STRING_POOL_TYPE {
                return err(format!("expected the value pool at {at:#x}, got {pty:#x}"));
            }
            StringPool::new(bytes, at)?
        };
        let pool_size = chunk_size(bytes, at)? as usize;
        at += pool_size;

        let mut packages = Vec::new();
        while at + 8 <= table_size {
            let (pty, package_header_size) = chunk_head(bytes, at)?;
            if pty == 0 {
                break;
            }
            let size = chunk_size(bytes, at)? as usize;
            if size < 8 || at + size > table_size {
                break;
            }
            if pty == RES_TABLE_PACKAGE_TYPE {
                packages.push(parse_package(bytes, at, package_header_size, &value_pool)?);
            }
            at += size;
        }
        Ok(Self { packages })
    }
}

fn parse_package(
    bytes: &[u8],
    at: usize,
    header_size: usize,
    value_pool: &StringPool<'_>,
) -> Result<ArscPackage> {
    let id = u32_at(bytes, at + 8)? as u8;
    // name is 128 UTF-16 code units, NUL-terminated.
    let name_field = &bytes[at + 12..at + 12 + 256];
    let name = decode_utf16_cstring(name_field);
    let type_strings = u32_at(bytes, at + 268)? as usize;
    let key_strings = u32_at(bytes, at + 276)? as usize;

    let type_pool = StringPool::new(bytes, at + type_strings)?;
    let key_pool = StringPool::new(bytes, at + key_strings)?;

    // Walk the package's child chunks for the type tables.
    let package_size = chunk_size(bytes, at)? as usize;
    let end = at + package_size;
    let mut types = Vec::new();
    let mut seen_types = std::collections::HashSet::new();
    let mut cursor = at + header_size;
    while cursor + 8 <= end {
        let (ty, type_header_size) = chunk_head(bytes, cursor)?;
        if ty == 0 {
            break;
        }
        let size = chunk_size(bytes, cursor)? as usize;
        if size < 8 || cursor + size > end {
            break;
        }
        if ty == RES_TABLE_TYPE_TYPE && !seen_types.contains(&bytes[cursor + 8]) {
            seen_types.insert(bytes[cursor + 8]);
            types.push(parse_type(
                bytes,
                cursor,
                type_header_size,
                id,
                &type_pool,
                &key_pool,
                value_pool,
            )?);
        }
        cursor += size;
    }
    types.sort_by_key(|t| t.id);
    Ok(ArscPackage { id, name, types })
}

fn parse_type(
    bytes: &[u8],
    at: usize,
    header_size: usize,
    package_id: u8,
    type_pool: &StringPool<'_>,
    key_pool: &StringPool<'_>,
    value_pool: &StringPool<'_>,
) -> Result<ArscType> {
    let type_id = bytes[at + 8];
    let entry_count = u32_at(bytes, at + 12)? as usize;
    let entries_start = u32_at(bytes, at + 16)? as usize;
    let name = if type_id >= 1 {
        type_pool.get(type_id as usize - 1)?
    } else {
        String::new()
    };

    let mut entries = Vec::with_capacity(entry_count);
    for index in 0..entry_count {
        let offset = u32_at(bytes, at + header_size + index * 4)?;
        if offset == NO_ENTRY {
            // A gap in the entry space: this resource index does not exist.
            continue;
        }
        let entry_at = at + entries_start + offset as usize;
        let (entry_size, flags, key) = parse_entry(bytes, entry_at)?;
        let name = key_pool.get(key as usize)?;
        let value = if flags & 0x0001 != 0 {
            // FLAG_COMPLEX: a bag of name/value maps; no single scalar value.
            ArscValue {
                data_type: 0,
                data: 0,
                rendered: "(complex)".into(),
            }
        } else if flags & 0x0008 != 0 {
            parse_compact_value(bytes, entry_at, entry_size, value_pool)?
        } else {
            parse_value(bytes, entry_at + 8, value_pool)?
        };
        entries.push(ArscEntry {
            resource_id: ((package_id as u32) << 24) | ((type_id as u32) << 16) | index as u32,
            name,
            value,
        });
    }
    Ok(ArscType {
        id: type_id,
        name,
        entries,
    })
}

fn parse_entry(bytes: &[u8], at: usize) -> Result<(u32, u32, u32)> {
    let size = u16_at(bytes, at)? as u32;
    let flags = u16_at(bytes, at + 2)? as u32;
    let key = u32_at(bytes, at + 4)?;
    Ok((size, flags, key))
}

fn parse_value(bytes: &[u8], at: usize, pool: &StringPool<'_>) -> Result<ArscValue> {
    // Res_value: {u16 size, u8 res0, u8 dataType, u32 data}.
    let data_type = *bytes
        .get(at + 3)
        .ok_or_else(|| QuarryError("truncated Res_value".to_string()))?;
    let data = u32_at(bytes, at + 4)?;
    Ok(render_value(data_type, data, pool))
}

/// Compact entries (FLAG_COMPACT) pack a small scalar into the entry itself:
/// `{u16 size, u16 flags, u32 key, u8 dataType, u8 padding[3], ...}` — the
/// value follows the key with the type byte at entry+8 and data at entry+12
/// for INT types, or is a string index for TYPE_STRING.
fn parse_compact_value(
    bytes: &[u8],
    entry_at: usize,
    _entry_size: u32,
    pool: &StringPool<'_>,
) -> Result<ArscValue> {
    let data_type = *bytes
        .get(entry_at + 8)
        .ok_or_else(|| QuarryError("truncated compact entry".to_string()))?;
    let data = match data_type {
        0x03 => u32_at(bytes, entry_at + 12)?, // string index
        _ => u32_at(bytes, entry_at + 12)?,
    };
    Ok(render_value(data_type, data, pool))
}

fn render_value(data_type: u8, data: u32, pool: &StringPool<'_>) -> ArscValue {
    let rendered = match data_type {
        0x00 => "null".to_string(),
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x03 => pool.get(data as usize).unwrap_or_default(),
        0x04 => format!("{}", f32::from_bits(data)),
        0x05 => format_dimension(data),
        0x06 => format_fraction(data),
        0x10 => format!("{}", data as i32),
        0x11 => format!("0x{data:x}"),
        0x12 => if data != 0 { "true" } else { "false" }.to_string(),
        0x1c => format!("#{:08x}", data),
        0x1d => format!("#{:06x}", data & 0xff_ffff),
        0x1e => format!("#{:04x}", (data >> 4) & 0x0fff | ((data >> 8) & 0xf000)),
        0x1f => format!("#{:03x}", data & 0x0fff),
        _ => format!("0x{data:08x}"),
    };
    ArscValue {
        data_type,
        data,
        rendered,
    }
}

fn format_dimension(data: u32) -> String {
    const UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];
    let unit = (data & 0xf) as usize;
    let unit = UNITS.get(unit).copied().unwrap_or("px");
    format!("{}{unit}", complex_mantissa(data))
}

fn format_fraction(data: u32) -> String {
    let unit = data & 0xf;
    let suffix = if unit == 1 { "%p" } else { "%" };
    format!("{}{suffix}", complex_mantissa(data))
}

/// Decode a complex (dimension/fraction) value's mantissa per its radix.
fn complex_mantissa(data: u32) -> String {
    let radix = (data >> 4) & 0x3;
    let mantissa = (data >> 8) & 0xff_ffff;
    let value = match radix {
        0 => mantissa as f64,
        1 => mantissa as f64 / 128.0,
        2 => mantissa as f64 / 32768.0,
        _ => mantissa as f64 / 8_388_608.0,
    };
    if value == value.trunc() {
        format!("{}", value as i64)
    } else {
        format!("{value:.}")
    }
}

fn decode_utf16_cstring(field: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i + 1 < field.len() {
        let unit = u16::from_le_bytes([field[i], field[i + 1]]);
        if unit == 0 {
            break;
        }
        out.push(char::from_u32(unit as u32).unwrap_or('\u{fffd}'));
        i += 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_arsc_fixture() {
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/minimal.arsc",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let arsc = Arsc::parse(&bytes).unwrap();
        assert_eq!(arsc.packages.len(), 1);
        let pkg = &arsc.packages[0];
        assert_eq!(pkg.id, 0x7f);
        assert_eq!(pkg.name, "com.test.minimal");

        let type_names: Vec<_> = pkg.types.iter().map(|t| (t.id, t.name.as_str())).collect();
        assert_eq!(
            type_names,
            vec![
                (1, "bool"),
                (2, "color"),
                (3, "dimen"),
                (4, "integer"),
                (5, "string"),
            ]
        );
        let find = |id: u32| {
            pkg.types
                .iter()
                .flat_map(|t| &t.entries)
                .find(|e| e.resource_id == id)
                .unwrap()
        };
        assert_eq!(find(0x7f010000).name, "enabled");
        assert_eq!(find(0x7f010000).value.rendered, "true");
        assert_eq!(find(0x7f020000).name, "brand");
        assert_eq!(find(0x7f030000).name, "pad");
        assert_eq!(find(0x7f030000).value.rendered, "8dp");
        assert_eq!(find(0x7f040000).value.rendered, "42");
        assert_eq!(find(0x7f050000).value.rendered, "Test App");
        assert_eq!(find(0x7f050001).value.rendered, "Hello, world");
    }
}
