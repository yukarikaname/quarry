//! One-buffer name storage for the native parsers.
//!
//! A multi-million-symbol binary would otherwise pay one heap allocation
//! per symbol name; instead every NUL-terminated string-table entry is
//! appended to a single arena at parse time and referenced by
//! `(offset, len)`. Valid UTF-8 borrows from the string table and never
//! allocates; the lossy fallback keeps odd identifiers parseable.
#![allow(dead_code)]

use crate::error::{QuarryError, Result, err};

/// Append the string at `offset` to `arena`; returns its `(offset, len)`.
pub fn push(heap: &[u8], offset: u32, arena: &mut Vec<u8>) -> Result<(u32, u32)> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    if start >= heap.len() {
        return err(format!(
            "string offset {offset} is past the end of its heap ({} bytes)",
            heap.len()
        ));
    }
    let end = heap[start..]
        .iter()
        .position(|b| *b == 0)
        .map(|p| start + p)
        .unwrap_or(heap.len());
    let lossy = String::from_utf8_lossy(&heap[start..end]);
    let off =
        u32::try_from(arena.len()).map_err(|_| QuarryError("name arena exceeds 4 GiB".into()))?;
    let start = arena.len();
    arena.extend_from_slice(lossy.as_bytes());
    let len = u32::try_from(arena.len() - start)
        .map_err(|_| QuarryError("name arena exceeds 4 GiB".into()))?;
    Ok((off, len))
}

/// The arena slice for one `(offset, len)` pair.
pub fn get(arena: &[u8], off: u32, len: u32) -> &str {
    let start = usize::try_from(off).unwrap_or(0);
    let end = start.saturating_add(usize::try_from(len).unwrap_or(0));
    std::str::from_utf8(arena.get(start..end).unwrap_or(&[])).unwrap_or("")
}
