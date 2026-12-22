//! Detect and open supported binary dataset formats without mixing their indices.

use crate::error::{Result, err};
use crate::shared::database::Database;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Android,
    Jvm,
    Wasm,
    Spirv,
    Python,
    Dotnet,
    Elf,
    Macho,
}

pub fn detect(paths: &[PathBuf]) -> Result<Format> {
    let mut detected = None;
    for path in paths {
        let format = detect_one(path)?;
        if let Some(previous) = detected {
            if previous != format {
                return err("mixed Android and JVM inputs in one dataset are not supported yet");
            }
        } else {
            detected = Some(format);
        }
    }
    detected.ok_or_else(|| crate::error::QuarryError("no input files".into()))
}

fn detect_one(path: &Path) -> Result<Format> {
    // Magic checks only need the head of the file. Reading 4 KiB keeps
    // detection off the critical path for large inputs — a 98 MB APK
    // would otherwise be read in full twice per cold open. The .NET check
    // can reach past the head through e_lfanew, so an MZ file whose NT
    // header may sit outside the window falls back to a full read.
    const HEAD: usize = 4096;
    use std::io::Read;
    let mut head = [0u8; HEAD];
    let mut file = std::fs::File::open(path)?;
    let mut head_len = 0;
    while head_len < HEAD {
        match file.read(&mut head[head_len..]) {
            Ok(0) => break,
            Ok(read) => head_len += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let bytes = &head[..head_len];
    if bytes.starts_with(b"dex\n") || bytes.starts_with(b"PK\x03\x04") {
        let extension = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(extension.as_str(), "jar" | "war" | "ear") {
            return Ok(Format::Jvm);
        }
        return Ok(Format::Android);
    }
    // Before the JVM magic check: CA FE BA BE is also the fat-binary magic,
    // and looks_like_macho structurally rejects Java class files. The fat
    // header validation bounds every slice against the input it is given,
    // so head-only bytes cannot settle a fat image — those get a full read.
    if crate::macho::parser::looks_like_macho(bytes) {
        return Ok(Format::Macho);
    }
    let fat_magic = [
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
        [0xca, 0xfe, 0xba, 0xbf],
        [0xbf, 0xba, 0xfe, 0xca],
    ]
    .iter()
    .any(|magic| bytes.starts_with(magic));
    if fat_magic && head_len == HEAD {
        // Mapping (not reading) keeps the fallback free: the fat header
        // validation only touches the first few dozen bytes.
        let mapped = crate::shared::mapped::MappedFile::open(path)?;
        if crate::macho::parser::looks_like_macho(mapped.bytes()) {
            return Ok(Format::Macho);
        }
    }
    if bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        return Ok(Format::Jvm);
    }
    if bytes.starts_with(b"\0asm") {
        return Ok(Format::Wasm);
    }
    if bytes.starts_with(&[0x03, 0x02, 0x23, 0x07]) {
        return Ok(Format::Spirv);
    }
    if bytes.starts_with(b"MZ")
        && !crate::dotnet::parser::looks_like_dotnet(bytes)
        && head_len == HEAD
    {
        let mapped = crate::shared::mapped::MappedFile::open(path)?;
        if crate::dotnet::parser::looks_like_dotnet(mapped.bytes()) {
            return Ok(Format::Dotnet);
        }
    }
    if crate::dotnet::parser::looks_like_dotnet(bytes) {
        return Ok(Format::Dotnet);
    }
    if crate::elf::parser::looks_like_elf(bytes) {
        return Ok(Format::Elf);
    }
    if head_len >= 16 && head[2] == b'\r' && head[3] == b'\n' {
        return Ok(Format::Python);
    }
    err(format!("unsupported input format: {}", path.display()))
}

#[derive(Clone, Debug)]
pub struct LoadOptions {
    pub include_opcode_hex: bool,
    pub include_constant_pool: bool,
    // DEX schema tables. One-shot `query --input ... --sql ...` sets these
    // from the SQL text so only referenced tables are built (unreferenced
    // tables still register, empty); `LoadOptions::full()` builds all.
    pub include_classes: bool,
    pub include_strings: bool,
    pub include_types: bool,
    pub include_protos: bool,
    pub include_proto_params: bool,
    pub include_fields: bool,
    pub include_methods: bool,
    pub include_method_opcodes: bool,
    pub include_class_interfaces: bool,
    pub include_class_fields: bool,
    pub include_class_methods: bool,
    pub include_code_items: bool,
    pub include_debug_lines: bool,
    pub include_debug_locals: bool,
    pub include_arsc: bool,
    pub include_manifest: bool,
    pub include_method_refs: bool,
    pub include_method_numbers: bool,
    pub include_method_calls: bool,
    pub include_method_strings: bool,
    pub include_method_field_accesses: bool,
    pub include_method_used_types: bool,
    pub include_raw_operands: bool,
    pub prepare_code: bool,
    pub retain_code: bool,
    /// Create the unified views (v_units/v_members/v_calls) after loading.
    /// One-shot queries skip them when the SQL never names one; the shell,
    /// MCP server and cache builds keep them.
    pub include_views: bool,
    /// Table names the one-shot SQL referenced (lowercased, with unified
    /// views expanded to their base tables). Formats with selective loading
    /// (ELF, Mach-O) parse and build only those tables; `None` builds every
    /// table (prepare-cache, MCP, shell, programmatic use).
    pub referenced_tables: Option<std::collections::HashSet<String>>,
}

impl LoadOptions {
    pub const fn full() -> Self {
        Self {
            include_opcode_hex: true,
            include_constant_pool: true,
            include_classes: true,
            include_strings: true,
            include_types: true,
            include_protos: true,
            include_proto_params: true,
            include_fields: true,
            include_methods: true,
            include_method_opcodes: true,
            include_class_interfaces: true,
            include_class_fields: true,
            include_class_methods: true,
            include_code_items: true,
            include_debug_lines: true,
            include_debug_locals: true,
            include_arsc: true,
            include_manifest: true,
            include_method_refs: true,
            include_method_numbers: true,
            include_method_calls: true,
            include_method_strings: true,
            include_method_field_accesses: true,
            include_method_used_types: true,
            include_raw_operands: true,
            prepare_code: true,
            retain_code: false,
            include_views: true,
            referenced_tables: None,
        }
    }
}

/// True when `table` should be built for a load: every table when no SQL
/// scan happened (`referenced_tables == None`), otherwise only the ones the
/// query referenced.
pub fn table_wanted(options: &LoadOptions, table: &str) -> bool {
    match &options.referenced_tables {
        None => true,
        Some(referenced) => referenced.contains(table),
    }
}

/// Materialize `output` as a persistent cache for `paths`. Every format
/// streams its rows straight into the file, so a full build never holds the
/// dataset in memory: peak RSS stays at parse size.
pub fn build_cache(paths: &[PathBuf], output: &Path, options: LoadOptions) -> Result<()> {
    let format = detect(paths)?;
    match format {
        Format::Android => crate::android::build_cache(paths, output, &options),
        Format::Jvm => crate::jvm::build_cache(paths, output, &options),
        Format::Wasm => crate::wasm::build_cache(paths, output, &options),
        Format::Spirv => crate::spirv::build_cache(paths, output, &options),
        Format::Python => crate::python::build_cache(paths, output, &options),
        Format::Dotnet => crate::dotnet::build_cache(paths, output, &options),
        Format::Elf => crate::elf::build_cache(paths, output, &options),
        Format::Macho => crate::macho::build_cache(paths, output, &options),
    }
}

/// Open a dataset for interactive or agent use: the lazy formats register
/// their tables without building (the first cell access builds once, so
/// opening a huge binary is instant), the rest open as usual.
pub fn open_interactive(paths: &[PathBuf], options: LoadOptions) -> Result<Database> {
    let format = detect(paths)?;
    match format {
        Format::Android => crate::android::open_lazy(paths, options),
        Format::Elf => crate::elf::open_lazy(paths, options),
        Format::Macho => crate::macho::open_lazy(paths, options),
        Format::Jvm => crate::jvm::open_lazy(paths, options),
        Format::Wasm => crate::wasm::open_lazy(paths, options),
        _ => open_dataset_with_options(paths, options),
    }
}

/// One-shot query open: Android, ELF and Mach-O datasets register their
/// tables lazily — cheap header counts answer scans, the first cell access
/// runs the full pipeline — while every other format opens as usual.
pub fn open_one_shot(paths: &[PathBuf], options: LoadOptions) -> Result<Database> {
    let format = detect(paths)?;
    if options.referenced_tables.is_some() {
        return match format {
            Format::Android => crate::android::open_lazy(paths, options),
            Format::Elf => crate::elf::open_lazy(paths, options),
            Format::Macho => crate::macho::open_lazy(paths, options),
            Format::Jvm => crate::jvm::open_lazy(paths, options),
            Format::Wasm => crate::wasm::open_lazy(paths, options),
            _ => open_dataset_with_options(paths, options),
        };
    }
    open_dataset_with_options(paths, options)
}

pub fn open_dataset_with_options(paths: &[PathBuf], options: LoadOptions) -> Result<Database> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    let started = std::time::Instant::now();
    let format = detect(paths)?;
    let detect_done = started.elapsed();
    let include_views = options.include_views;
    let database = match format {
        Format::Android => crate::android::open_dataset(paths, options),
        Format::Jvm => crate::jvm::open_dataset(paths, options),
        Format::Wasm => crate::wasm::open_dataset(paths, options),
        Format::Spirv => crate::spirv::open_dataset(paths, options),
        Format::Python => crate::python::open_dataset(paths, options),
        Format::Dotnet => crate::dotnet::open_dataset(paths, options),
        Format::Elf => crate::elf::open_dataset(paths, options),
        Format::Macho => crate::macho::open_dataset(paths, options),
    }?;
    let open_done = started.elapsed();
    if include_views {
        crate::unified::create_views(&database.connection, format)?;
    }
    if timing {
        eprintln!(
            "timing: detect={:.3}s open={:.3}s total={:.3}s",
            detect_done.as_secs_f64(),
            (open_done - detect_done).as_secs_f64(),
            open_done.as_secs_f64(),
        );
    }
    Ok(database)
}
