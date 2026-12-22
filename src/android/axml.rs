//! Parser for Android's binary XML (AXML) format — the compiled form of
//! AndroidManifest.xml inside APKs.
//!
//! Layout validated against aapt/aapt2-compiled manifests: an 8-byte file
//! header (magic 0x00080003), a string-pool chunk, an optional resource-id
//! map, then the XML chunk tree. START_ELEMENT attributes live at
//! chunk+16+attributeStart, `attributeSize` bytes each:
//! {ns u32, name u32, rawValue u32, size u16, res0 u8, dataType u8, data u32}.
//! Namespace chunks map URI strings to prefixes (`android`).

use crate::error::{QuarryError, Result, err};

/// Decoded attribute value by AXML data type.
#[derive(Debug, PartialEq)]
pub enum AttrValue {
    Str(String),
    Int(i64),
    Bool(bool),
    /// Resource reference (data type 0x01); the raw resource id.
    Ref(u32),
    /// Any other data type, kept as the raw data word.
    Other(u32),
}

#[derive(Debug)]
pub struct AxmlAttr {
    /// Qualified name, e.g. `android:name` (prefix resolved through the
    /// namespace chunks) or the bare name when unnamespaceed.
    pub name: String,
    pub value: AttrValue,
}

#[derive(Debug)]
pub struct AxmlElement {
    pub kind: String,
    pub line: u32,
    pub attrs: Vec<AxmlAttr>,
    pub children: Vec<AxmlElement>,
}

#[derive(Debug)]
pub struct AxmlDocument {
    /// Top-level elements, in document order (usually just `manifest`).
    pub elements: Vec<AxmlElement>,
}

const NO_INDEX: u32 = 0xFFFF_FFFF;

/// Parses a whole AXML document into its element tree.
pub fn parse(bytes: &[u8]) -> Result<AxmlDocument> {
    if bytes.len() < 12 || u32_at(bytes, 0)? != 0x0008_0003 {
        return err("not an AXML file (bad magic)");
    }
    let file_size = (u32_at(bytes, 4)? as usize).min(bytes.len());
    let strings = StringPool::parse(bytes, file_size)?;
    // URI -> prefix, from the START_NAMESPACE chunks.
    let mut namespaces: Vec<(String, String)> = Vec::new();
    let mut roots: Vec<AxmlElement> = Vec::new();
    let mut stack: Vec<AxmlElement> = Vec::new();
    let mut pos = 8usize;
    while pos + 8 <= file_size {
        let chunk_type = u16_at(bytes, pos)?;
        let chunk_size = u32_at(bytes, pos + 4)? as usize;
        if chunk_size < 8 || pos + chunk_size > file_size {
            return err(format!("AXML chunk at 0x{pos:x} has bad size {chunk_size}"));
        }
        match chunk_type {
            // String pool (already parsed) and the resource-id map carry no
            // elements; everything else below is chunk-tree noise for us.
            0x0001 | 0x0101 | 0x0104 | 0x0180 | 0x0181 => {}
            0x0100 => {
                // START_NAMESPACE: prefix @16, uri @20 (chunk-relative).
                let prefix_idx = u32_at(bytes, pos + 16)?;
                let uri_idx = u32_at(bytes, pos + 20)?;
                if prefix_idx != NO_INDEX && uri_idx != NO_INDEX {
                    namespaces.push((strings.get(uri_idx)?, strings.get(prefix_idx)?));
                }
            }
            0x0102 => {
                let line = u32_at(bytes, pos + 8)?;
                let name_idx = u32_at(bytes, pos + 20)?;
                let attr_start = u16_at(bytes, pos + 24)? as usize;
                let attr_size = u16_at(bytes, pos + 26)? as usize;
                let attr_count = u16_at(bytes, pos + 28)? as usize;
                if attr_size < 20 {
                    return err(format!("AXML attribute size {attr_size} is too small"));
                }
                let mut attrs = Vec::with_capacity(attr_count);
                for index in 0..attr_count {
                    let at = pos
                        .checked_add(16 + attr_start + index * attr_size)
                        .ok_or_else(|| QuarryError("AXML attribute offset overflow".into()))?;
                    if at + 20 > pos + chunk_size {
                        return err(format!("AXML attribute at 0x{at:x} exceeds its chunk"));
                    }
                    attrs.push(parse_attribute(bytes, at, &strings, &namespaces)?);
                }
                stack.push(AxmlElement {
                    kind: strings.get(name_idx)?,
                    line,
                    attrs,
                    children: Vec::new(),
                });
            }
            0x0103 => {
                // END_ELEMENT: close the innermost open element.
                if let Some(element) = stack.pop() {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(element),
                        None => roots.push(element),
                    }
                }
            }
            _ => {}
        }
        pos += chunk_size;
    }
    // Well-formed files close every element; tolerate truncated tails.
    while let Some(element) = stack.pop() {
        match stack.last_mut() {
            Some(parent) => parent.children.push(element),
            None => roots.push(element),
        }
    }
    Ok(AxmlDocument { elements: roots })
}

fn parse_attribute(
    bytes: &[u8],
    at: usize,
    strings: &StringPool,
    namespaces: &[(String, String)],
) -> Result<AxmlAttr> {
    let ns_idx = u32_at(bytes, at)?;
    let name_idx = u32_at(bytes, at + 4)?;
    let raw_idx = u32_at(bytes, at + 8)?;
    let data_type = bytes[at + 15];
    let data = u32_at(bytes, at + 16)?;
    let bare = strings.get(name_idx)?;
    let name = match ns_idx {
        NO_INDEX => bare,
        _ => {
            let uri = strings.get(ns_idx)?;
            match namespaces.iter().find(|(u, _)| *u == uri) {
                Some((_, prefix)) => format!("{prefix}:{bare}"),
                None => bare,
            }
        }
    };
    let value = match data_type {
        0x03 => AttrValue::Str(match strings.try_get(data) {
            Some(text) => text,
            None if raw_idx != NO_INDEX => strings.get(raw_idx)?,
            None => String::new(),
        }),
        0x10 | 0x11 => AttrValue::Int(data as i32 as i64),
        0x12 => AttrValue::Bool(data != 0),
        0x01 => AttrValue::Ref(data),
        _ => AttrValue::Other(data),
    };
    Ok(AxmlAttr { name, value })
}

struct StringPool {
    strings: Vec<String>,
}

impl StringPool {
    fn parse(bytes: &[u8], file_size: usize) -> Result<Self> {
        if u16_at(bytes, 8)? != 0x0001 {
            return err("AXML: first chunk is not a string pool");
        }
        let header = u16_at(bytes, 10)? as usize;
        let count = u32_at(bytes, 16)? as usize;
        let flags = u32_at(bytes, 24)?;
        let strings_start = u32_at(bytes, 28)? as usize;
        let data_base = 8usize
            .checked_add(strings_start)
            .ok_or_else(|| QuarryError("AXML string pool data offset overflow".into()))?;
        if data_base > file_size {
            return err("AXML string pool data offset out of bounds");
        }
        let utf8 = flags & 0x100 != 0;
        let mut strings = Vec::with_capacity(count.min(64 * 1024));
        for index in 0..count {
            let offset_at = 8usize
                .checked_add(header + index * 4)
                .ok_or_else(|| QuarryError("AXML string offset table overflow".into()))?;
            let offset = u32_at(bytes, offset_at)? as usize;
            let at = data_base
                .checked_add(offset)
                .ok_or_else(|| QuarryError("AXML string data offset overflow".into()))?;
            if at >= file_size {
                return err(format!("AXML string {index} offset out of bounds"));
            }
            strings.push(if utf8 {
                let (char_len, at) = read_extended_u8(bytes, at)?;
                let (byte_len, at) = read_extended_u8(bytes, at)?;
                let _ = char_len;
                let end = at
                    .checked_add(byte_len)
                    .filter(|end| *end <= file_size)
                    .ok_or_else(|| QuarryError(format!("AXML string {index} truncated")))?;
                String::from_utf8_lossy(&bytes[at..end]).into_owned()
            } else {
                let mut at = at;
                let mut units = u16_at(bytes, at)? as usize;
                at += 2;
                if units & 0x8000 != 0 {
                    let more = u16_at(bytes, at)? as usize;
                    at += 2;
                    units = ((units & 0x7fff) << 16) | more;
                }
                let end = at
                    .checked_add(units * 2)
                    .filter(|end| *end <= file_size)
                    .ok_or_else(|| QuarryError(format!("AXML string {index} truncated")))?;
                let decoded: Vec<u16> = bytes[at..end]
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                String::from_utf16_lossy(&decoded)
            });
        }
        Ok(Self { strings })
    }

    fn get(&self, index: u32) -> Result<String> {
        self.try_get(index)
            .ok_or_else(|| QuarryError(format!("AXML string index {index} out of range")))
    }

    fn try_get(&self, index: u32) -> Option<String> {
        self.strings.get(index as usize).cloned()
    }
}

fn read_extended_u8(bytes: &[u8], at: usize) -> Result<(usize, usize)> {
    let first = *bytes
        .get(at)
        .ok_or_else(|| QuarryError("AXML truncated extended length".into()))?;
    if first & 0x80 == 0 {
        return Ok((first as usize, at + 1));
    }
    let second = *bytes
        .get(at + 1)
        .ok_or_else(|| QuarryError("AXML truncated extended length".into()))?;
    Ok(((((first & 0x7f) as usize) << 8) | second as usize, at + 2))
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    bytes
        .get(offset..offset + 2)
        .map(|slice| u16::from_le_bytes([slice[0], slice[1]]))
        .ok_or_else(|| QuarryError(format!("truncated u16 at {offset}")))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    bytes
        .get(offset..offset + 4)
        .map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
        .ok_or_else(|| QuarryError(format!("truncated u32 at {offset}")))
}
