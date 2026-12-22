//! APK/JAR/ZIP central-directory reader with raw DEFLATE decompression.

use crate::error::{QuarryError, Result, err};
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct DexInput {
    pub source_path: String,
    pub entry_name: String,
    pub bytes: Vec<u8>,
}

pub type JvmInput = DexInput;

pub fn read_jvm_inputs(paths: &[PathBuf]) -> Result<Vec<JvmInput>> {
    let mut output = Vec::new();
    for path in paths {
        let bytes = std::fs::read(path)?;
        if bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
            output.push(JvmInput {
                source_path: path.display().to_string(),
                entry_name: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                bytes,
            });
            continue;
        }
        if bytes.starts_with(b"PK\x03\x04") {
            for entry in zip_entries(&bytes)? {
                if entry.name.ends_with(".class")
                    && entry.data.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
                {
                    output.push(JvmInput {
                        source_path: path.display().to_string(),
                        entry_name: entry.name,
                        bytes: entry.data,
                    });
                }
            }
            continue;
        }
        return err(format!(
            "{} is neither JVM .class nor JAR/ZIP",
            path.display()
        ));
    }
    if output.is_empty() {
        return err("no readable JVM .class members found in input");
    }
    Ok(output)
}

/// One APK/ZIP input's compiled AndroidManifest.xml.
pub struct ManifestInput {
    pub source_path: String,
    pub bytes: Vec<u8>,
}

/// Parsed inputs: DEX members plus the per-path manifest (aligned with the
/// input paths; None for raw DEX inputs or ZIPs without a manifest entry).
/// `arsc` is the first `resources.arsc` found, if any.
pub struct AndroidInputs {
    pub dexes: Vec<DexInput>,
    pub manifests: Vec<Option<ManifestInput>>,
    pub arsc: Option<Vec<u8>>,
}

pub fn read_inputs(paths: &[PathBuf]) -> Result<AndroidInputs> {
    let mut dexes = Vec::new();
    let mut manifests = Vec::new();
    let mut arsc = None;
    let mut has_ipa_payload = false;
    for path in paths {
        // Containers are mapped, not read: the directory scan and the
        // per-entry inflate borrow the mapping, and only the inflated
        // entries stay owned. A bare DEX is copied into its input either
        // way, and the mapping drops with the loop iteration.
        let mapped = crate::shared::mapped::MappedFile::open(path)?;
        let bytes = mapped.bytes();
        if bytes.starts_with(b"dex\n") {
            dexes.push(DexInput {
                source_path: path.display().to_string(),
                entry_name: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                bytes: bytes.to_vec(),
            });
            manifests.push(None);
            continue;
        }
        if bytes.starts_with(b"PK\x03\x04") {
            let mut manifest = None;
            for entry in zip_entries(bytes)? {
                if entry.name.starts_with("Payload/") {
                    // iOS app bundle layout (Payload/*.app/...); the DEX
                    // loader cannot use it, but the error should say so.
                    has_ipa_payload = true;
                } else if entry.name == "AndroidManifest.xml" {
                    manifest = Some(ManifestInput {
                        source_path: path.display().to_string(),
                        bytes: entry.data,
                    });
                } else if entry.name == "resources.arsc" && arsc.is_none() {
                    arsc = Some(entry.data);
                } else if is_dex_entry(&entry.name) && entry.data.starts_with(b"dex\n") {
                    dexes.push(DexInput {
                        source_path: path.display().to_string(),
                        entry_name: entry.name,
                        bytes: entry.data,
                    });
                }
            }
            manifests.push(manifest);
            continue;
        }
        return err(format!("{} is neither DEX nor ZIP/APK/JAR", path.display()));
    }
    if dexes.is_empty() {
        if has_ipa_payload {
            return err(
                "iOS app bundle (IPA) detected — quarry does not extract IPA containers yet; unzip the bundle and open the Mach-O binaries in Payload/*.app directly (Mach-O is parsed natively)",
            );
        }
        return err("no readable DEX members found in input");
    }
    Ok(AndroidInputs {
        dexes,
        manifests,
        arsc,
    })
}

pub fn is_dex_entry(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    base == "classes.dex"
        || base
            .strip_prefix("classes")
            .and_then(|s| s.strip_suffix(".dex"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

struct ZipEntry {
    name: String,
    data: Vec<u8>,
}

/// Central-directory metadata for one ZIP entry, without any entry data.
pub struct ZipEntryMeta {
    pub name: String,
    pub local: usize,
    pub method: u16,
    pub compressed: usize,
    pub uncompressed: usize,
}

/// True when the loader needs this entry's bytes: DEX, class, manifest and
/// resource-table entries are decoded on demand; large media entries are
/// skipped without inflating them.
fn entry_is_inflated(name: &str) -> bool {
    is_dex_entry(name)
        || name.ends_with(".class")
        || name == "AndroidManifest.xml"
        || name == "resources.arsc"
}

/// Phase 1 of the ZIP read: parse the central directory — cheap, sequential,
/// and without inflating anything. The lazy loader scans with this and only
/// inflates the byte ranges it actually reads.
pub fn zip_scan(bytes: &[u8]) -> Result<Vec<ZipEntryMeta>> {
    let search_start = bytes.len().saturating_sub(65_557);
    let Some(eocd) = bytes[search_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .map(|p| p + search_start)
    else {
        return err("ZIP end of central directory not found");
    };
    if eocd + 22 > bytes.len() {
        return err("truncated ZIP directory");
    }
    let count = u16_at(bytes, eocd + 10)? as usize;
    let mut central = u32_at(bytes, eocd + 16)? as usize;
    let mut records: Vec<ZipEntryMeta> = Vec::new();
    for _ in 0..count {
        if central + 46 > bytes.len() || &bytes[central..central + 4] != b"PK\x01\x02" {
            return err("bad ZIP central-directory entry");
        }
        let method = u16_at(bytes, central + 10)?;
        let compressed = u32_at(bytes, central + 20)? as usize;
        let uncompressed = u32_at(bytes, central + 24)? as usize;
        let name_len = u16_at(bytes, central + 28)? as usize;
        let extra_len = u16_at(bytes, central + 30)? as usize;
        let comment_len = u16_at(bytes, central + 32)? as usize;
        let local = u32_at(bytes, central + 42)? as usize;
        let name_start = central + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| QuarryError("ZIP name overflow".into()))?;
        if name_end > bytes.len() {
            return err("truncated ZIP name");
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        records.push(ZipEntryMeta {
            name,
            local,
            method,
            compressed,
            uncompressed,
        });
        central = name_end
            .checked_add(extra_len + comment_len)
            .ok_or_else(|| QuarryError("ZIP directory overflow".into()))?;
    }
    Ok(records)
}

fn zip_entries(bytes: &[u8]) -> Result<Vec<ZipEntry>> {
    let records = zip_scan(bytes)?;
    // Phase 2: inflate the selected entries in parallel. Each DEFLATE stream
    // is serial, but a 16-DEX APK carries 16 independent streams.
    let data: Vec<Vec<u8>> = crate::shared::parallel::try_map(&records, |record| {
        if entry_is_inflated(&record.name) {
            read_local_data(
                bytes,
                record.local,
                record.method,
                record.compressed,
                record.uncompressed,
            )
        } else {
            Ok(Vec::new())
        }
    })?;
    Ok(records
        .into_iter()
        .zip(data)
        .map(|(record, data)| ZipEntry {
            name: record.name,
            data,
        })
        .collect())
}

/// Offset of one entry's compressed data inside the container.
pub fn local_data_start(bytes: &[u8], local: usize) -> Result<usize> {
    if local + 30 > bytes.len() || &bytes[local..local + 4] != b"PK\x03\x04" {
        return err("bad ZIP local header");
    }
    let name_len = u16_at(bytes, local + 26)? as usize;
    let extra_len = u16_at(bytes, local + 28)? as usize;
    local
        .checked_add(30 + name_len + extra_len)
        .ok_or_else(|| QuarryError("ZIP data offset overflow".into()))
}

fn read_local_data(
    bytes: &[u8],
    local: usize,
    method: u16,
    compressed: usize,
    uncompressed: usize,
) -> Result<Vec<u8>> {
    let start = local_data_start(bytes, local)?;
    let end = start
        .checked_add(compressed)
        .ok_or_else(|| QuarryError("ZIP data size overflow".into()))?;
    if end > bytes.len() {
        return err("truncated ZIP member data");
    }
    match method {
        0 => Ok(bytes[start..end].to_vec()),
        8 => inflate_raw(&bytes[start..end], uncompressed),
        other => err(format!("unsupported ZIP compression method {other}")),
    }
}

/// Inflate the first `want` bytes of a raw DEFLATE stream, returning the
/// buffer and how many of its bytes are valid. Header-driven counts only
/// need the leading bytes of each DEX; inflating whole streams of a large
/// APK costs tens of milliseconds that a `count(*)` never reads back.
pub fn inflate_prefix(input: &[u8], want: usize) -> Result<(Vec<u8>, usize)> {
    let mut output = vec![0u8; want];
    if want == 0 {
        return Ok((output, 0));
    }
    let mut stream = ZStream {
        next_in: input.as_ptr() as *mut u8,
        avail_in: input.len() as c_uint,
        total_in: 0,
        next_out: output.as_mut_ptr(),
        avail_out: output.len() as c_uint,
        total_out: 0,
        msg: std::ptr::null_mut(),
        state: std::ptr::null_mut(),
        zalloc: std::ptr::null_mut(),
        zfree: std::ptr::null_mut(),
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    // SAFETY: stream layout matches z_stream; buffers outlive all zlib calls.
    let init = unsafe {
        inflateInit2_(
            &mut stream,
            -15,
            zlibVersion(),
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if init != 0 {
        return err(format!("zlib inflateInit2 failed: {init}"));
    }
    // SAFETY: stream is initialized; Z_NO_FLUSH (0) fills the output buffer
    // or consumes the input without forcing stream completion.
    let outcome = loop {
        let status = unsafe { inflate(&mut stream, 0) };
        match status {
            1 => break Ok(stream.total_out as usize), // Z_STREAM_END
            0 if stream.avail_out == 0 => break Ok(output.len()), // prefix complete
            0 if stream.avail_in == 0 => break Ok(stream.total_out as usize), // truncated stream
            0 => continue,
            other => break Err(format!("raw DEFLATE prefix failed: status {other}")),
        }
    };
    // SAFETY: release resources allocated by inflateInit2_.
    unsafe { inflateEnd(&mut stream) };
    match outcome {
        Ok(valid) => {
            let valid = valid.min(output.len());
            Ok((output, valid))
        }
        Err(message) => err(message),
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| QuarryError(format!("truncated u16 at {offset}")))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| QuarryError(format!("truncated u32 at {offset}")))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

#[repr(C)]
struct ZStream {
    next_in: *mut u8,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut u8,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *mut c_char,
    state: *mut c_void,
    zalloc: *mut c_void,
    zfree: *mut c_void,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

#[link(name = "z")]
unsafe extern "C" {
    fn zlibVersion() -> *const c_char;
    fn inflateInit2_(
        stream: *mut ZStream,
        window_bits: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn inflate(stream: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(stream: *mut ZStream) -> c_int;
}

fn inflate_raw(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    if expected > 512 * 1024 * 1024 {
        return err(format!(
            "ZIP member exceeds 512 MiB decompression budget: {expected}"
        ));
    }
    let mut output = vec![0u8; expected];
    let mut stream = ZStream {
        next_in: input.as_ptr() as *mut u8,
        avail_in: input.len() as c_uint,
        total_in: 0,
        next_out: output.as_mut_ptr(),
        avail_out: output.len() as c_uint,
        total_out: 0,
        msg: std::ptr::null_mut(),
        state: std::ptr::null_mut(),
        zalloc: std::ptr::null_mut(),
        zfree: std::ptr::null_mut(),
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    // SAFETY: stream layout matches z_stream; buffers outlive all zlib calls.
    let init = unsafe {
        inflateInit2_(
            &mut stream,
            -15,
            zlibVersion(),
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if init != 0 {
        return err(format!("zlib inflateInit2 failed: {init}"));
    }
    // SAFETY: stream is initialized; Z_FINISH=4 requests completion.
    let status = unsafe { inflate(&mut stream, 4) };
    // SAFETY: release resources allocated by inflateInit2_.
    unsafe { inflateEnd(&mut stream) };
    if status != 1 || stream.total_out as usize != expected {
        return err(format!(
            "raw DEFLATE failed: status {status}, produced {} of {expected} bytes",
            stream.total_out
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_prefix_returns_the_leading_bytes() {
        // A stored (uncompressed) DEFLATE block: final bit + BTYPE 00, then
        // LEN / ~LEN, then the raw bytes. Deterministic without a compressor.
        let payload: Vec<u8> = (0..200u32).map(|i| (i % 251) as u8).collect();
        let len = payload.len() as u16;
        let mut stream = vec![0x01, (len & 0xff) as u8, (len >> 8) as u8];
        stream.extend_from_slice(&[(!len) as u8, ((!len) >> 8) as u8]);
        stream.extend_from_slice(&payload);

        let (out, valid) = inflate_prefix(&stream, 64).unwrap();
        assert_eq!(valid, 64);
        assert_eq!(&out[..64], &payload[..64]);

        // A prefix longer than the stream ends at the stream.
        let (out, valid) = inflate_prefix(&stream, 4096).unwrap();
        assert_eq!(valid, 200);
        assert_eq!(&out[..200], &payload[..]);

        // A truncated stream yields fewer bytes, never padded garbage.
        let (_out, valid) = inflate_prefix(&stream[..10], 64).unwrap();
        assert!(valid < 64, "truncated prefix claimed {valid} valid bytes");
    }

    #[test]
    fn rejects_unknown_input() {
        let path = std::env::temp_dir().join("quarry-invalid-input.bin");
        std::fs::write(&path, b"not an apk").unwrap();
        assert!(read_inputs(&[path]).is_err());
    }

    #[test]
    fn recognizes_only_standard_dex_names() {
        assert!(is_dex_entry("classes.dex"));
        assert!(is_dex_entry("classes12.dex"));
        assert!(!is_dex_entry("classes.dex.bak"));
        assert!(!is_dex_entry("classes2.dex/"));
        let jar = std::fs::read(format!(
            "{}/tests/fixtures/example.jar",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        assert!(
            zip_entries(&jar)
                .unwrap()
                .iter()
                .any(|entry| entry.name == "Example.class"
                    && entry.data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]))
        );
    }
}
