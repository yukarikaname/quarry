//! Mach-O relational schema and loader.
//!
//! Tables expose the structural metadata of native binaries (header,
//! segments, sections, symbols) so agents can triage Mach-O inputs — thin
//! or fat (one row set per architecture slice) — with SQL. There is no
//! disassembly and no relocation/fixup decoding: `decode` is not supported
//! for Mach-O inputs and says so explicitly.
//!
//! Rows land in column vectors and register as virtual tables — the same
//! shape the DEX loader uses — so building a dataset costs vector pushes
//! instead of one SQLite insert per row.

pub mod parser;

use crate::error::{QuarryError, Result, err};
use crate::macho::parser::MachOFile;
use crate::shared::database::Database;
use crate::shared::mapped::MappedFile;
use crate::shared::sqlite::{Connection, Statement};
use crate::shared::table::{TableSet, TableSpec};
use crate::shared::vtab::{SharedBuild, Sink, TableData, register_lazy_table, row, text, u, wide};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const MACHO_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "macho_files",
        columns: "file_id UInt32,slice_idx UInt32,source_path Utf8,entry_name Utf8,arch Utf8,cpu_subtype UInt32,filetype Utf8,ncmds UInt32,sizeofcmds UInt32,flags UInt32,uuid Utf8,minos Utf8,sdk Utf8,entry UInt64",
    },
    TableSpec {
        name: "macho_segments",
        columns: "file_id UInt32,slice_idx UInt32,segment_idx UInt32,name Utf8,vmaddr UInt64,vmsize UInt64,fileoff UInt64,filesize UInt64,maxprot UInt32,initprot UInt32,nsects UInt32,flags UInt32",
    },
    TableSpec {
        name: "macho_sections",
        columns: "file_id UInt32,slice_idx UInt32,section_idx UInt32,segment_idx UInt32,segment Utf8,name Utf8,addr UInt64,size UInt64,offset UInt64,align UInt32,reloff UInt32,nreloc UInt32,flags UInt32",
    },
    TableSpec {
        name: "macho_symbols",
        columns: "file_id UInt32,slice_idx UInt32,symbol_idx UInt32,name Utf8,value UInt64,type Utf8,binding Utf8,section Utf8,section_idx Int64,undefined UInt32,stab UInt32",
    },
];

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    let started = std::time::Instant::now();
    let connection = Connection::memory()?;
    let result = (|| -> Result<()> {
        // Selective loading: the symbol walk is the only heavy part of a
        // slice; skip it when the query does not name macho_symbols.
        let want_symbols = crate::dataset::table_wanted(&options, "macho_symbols");
        let mut builders = TableSet::new(MACHO_TABLES);
        for (file_id, path) in paths.iter().enumerate() {
            let file_started = std::time::Instant::now();
            let mapped = crate::shared::mapped::MappedFile::open(path)?;
            let bytes = mapped.bytes();
            let read_done = file_started.elapsed();
            let macho = MachOFile::parse_with(bytes, want_symbols)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            let parse_done = file_started.elapsed();
            insert_macho(&mut builders, file_id as u32, path, &macho, &options)?;
            if timing {
                eprintln!(
                    "macho timing: read={:.3}s parse={:.3}s build={:.3}s",
                    read_done.as_secs_f64(),
                    (parse_done - read_done).as_secs_f64(),
                    (file_started.elapsed() - parse_done).as_secs_f64(),
                );
            }
        }
        builders.register(&connection)?;
        if timing {
            eprintln!(
                "macho timing: total={:.3}s",
                started.elapsed().as_secs_f64()
            );
        }
        Ok(())
    })();
    result?;
    Ok(Database {
        connection,
        path: None,
        android: None,
        jvm: None,
        android_source: None,
        jvm_source: None,
        wasm: None,
        spirv: None,
        python: None,
        dotnet: None,
        dotnet_source: None,
    })
}

/// Entry counts derivable from the Mach-O headers and load commands alone
/// — the cheap half of a lazy open. Every slice contributes its
/// `LC_SYMTAB` count and its parsed segment/section lists.
struct HeaderCounts {
    symbols: usize,
    sections: usize,
    segments: usize,
    files: usize,
}

fn header_counts(paths: &[PathBuf]) -> Result<HeaderCounts> {
    let mut totals = HeaderCounts {
        symbols: 0,
        sections: 0,
        segments: 0,
        files: 0,
    };
    for path in paths {
        let mapped = MappedFile::open(path)?;
        let macho = MachOFile::parse_with(mapped.bytes(), false)
            .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
        for slice in &macho.slices {
            totals.symbols += slice.symtab_nsyms as usize;
            totals.sections += slice.sections.len();
            totals.segments += slice.segments.len();
            totals.files += 1;
        }
    }
    Ok(totals)
}

/// Row counts for the lazy tables: the options-excluded tables are empty,
/// the header-derivable ones answer from the counts, everything else
/// materializes on access.
fn lazy_row_counts(
    counts: &HeaderCounts,
    options: &crate::dataset::LoadOptions,
) -> HashMap<&'static str, usize> {
    let mut row_counts: HashMap<&'static str, usize> = HashMap::new();
    for spec in MACHO_TABLES {
        if !crate::dataset::table_wanted(options, spec.name) {
            row_counts.insert(spec.name, 0);
        }
    }
    if crate::dataset::table_wanted(options, "macho_files") {
        row_counts.insert("macho_files", counts.files);
    }
    if crate::dataset::table_wanted(options, "macho_symbols") {
        row_counts.insert("macho_symbols", counts.symbols);
    }
    if crate::dataset::table_wanted(options, "macho_sections") {
        row_counts.insert("macho_sections", counts.sections);
    }
    if crate::dataset::table_wanted(options, "macho_segments") {
        row_counts.insert("macho_segments", counts.segments);
    }
    row_counts
}

/// Open a one-shot query dataset whose tables build lazily: counts derived
/// from the headers and load commands answer scans that never read a cell,
/// and the first cell access runs the full parse-and-build once through
/// the shared memoized recipe.
pub fn open_lazy(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let connection = Connection::memory()?;
    let counts = header_counts(paths)?;
    let row_counts = lazy_row_counts(&counts, &options);
    let include_views = options.include_views;
    let paths = Arc::new(paths.to_vec());
    let build = SharedBuild::new(Box::new(move || -> Result<Vec<Arc<TableData>>> {
        let mut set = TableSet::new(MACHO_TABLES);
        for (file_id, path) in paths.iter().enumerate() {
            let mapped = MappedFile::open(path)?;
            let want_symbols = crate::dataset::table_wanted(&options, "macho_symbols");
            let macho = MachOFile::parse_with(mapped.bytes(), want_symbols)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_macho(&mut set, file_id as u32, path, &macho, &options)?;
        }
        set.into_tables()
    }));
    for (index, spec) in MACHO_TABLES.iter().enumerate() {
        let columns = spec.columns.split(',').collect::<Vec<_>>();
        register_lazy_table(
            &connection,
            spec.name,
            &columns,
            row_counts.get(spec.name).copied(),
            build.clone(),
            index,
        )?;
    }
    if include_views {
        crate::unified::create_views(&connection, crate::dataset::Format::Macho)?;
    }
    Ok(Database {
        connection,
        path: None,
        android: None,
        jvm: None,
        android_source: None,
        jvm_source: None,
        wasm: None,
        spirv: None,
        python: None,
        dotnet: None,
        dotnet_source: None,
    })
}

/// Build a persistent cache by streaming rows straight into the output file
/// through positional INSERTs — the Mach-O counterpart of the DEX cache
/// path. Peak memory stays at parse size instead of the full symbol tables;
/// on a multi-million-symbol game binary that is the difference between
/// gigabytes and a few hundred megabytes.
pub fn build_cache(
    paths: &[PathBuf],
    output: &Path,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    if output.exists() {
        return err(format!("cache file already exists: {}", output.display()));
    }
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let connection = Connection::open(output, false)?;
    connection.configure_bulk_load()?;
    connection.execute("BEGIN")?;
    for spec in MACHO_TABLES {
        connection.execute(&format!(
            "CREATE TABLE \"{}\" ({})",
            spec.name, spec.columns
        ))?;
    }
    crate::unified::create_views(&connection, crate::dataset::Format::Macho)?;
    let result = (|| -> Result<()> {
        let mut set = TableSet::<Statement>::streaming(&connection, MACHO_TABLES)?;
        for (file_id, path) in paths.iter().enumerate() {
            let mapped = MappedFile::open(path)?;
            let want_symbols = crate::dataset::table_wanted(options, "macho_symbols");
            let macho = MachOFile::parse_with(mapped.bytes(), want_symbols)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_macho(&mut set, file_id as u32, path, &macho, options)?;
        }
        Ok(())
    })();
    if result.is_ok() {
        let _ = connection.execute("COMMIT");
    } else {
        let _ = connection.execute("ROLLBACK");
        // Unlink the partial file; the open connection's descriptors close
        // with the process and the inode disappears with them.
        let _ = std::fs::remove_file(output);
    }
    result
}

fn insert_macho<B: Sink>(
    builders: &mut TableSet<B>,
    file_id: u32,
    path: &Path,
    macho: &MachOFile,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let source = path.display().to_string();
    let entry = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    for slice in &macho.slices {
        let slice_idx = slice.slice_idx;
        if crate::dataset::table_wanted(options, "macho_files") {
            let f = builders.builder("macho_files")?;
            u(f, 1, file_id)?;
            u(f, 2, slice_idx)?;
            text(f, 3, &source)?;
            text(f, 4, &entry)?;
            text(f, 5, &slice.arch())?;
            u(f, 6, slice.cpu_subtype)?;
            text(f, 7, &slice.type_name())?;
            u(f, 8, slice.ncmds)?;
            u(f, 9, slice.sizeofcmds)?;
            u(f, 10, slice.flags)?;
            text(
                f,
                11,
                &slice
                    .uuid
                    .map(|uuid| render_uuid(&uuid))
                    .unwrap_or_default(),
            )?;
            text(f, 12, slice.minos.as_deref().unwrap_or(""))?;
            text(f, 13, slice.sdk.as_deref().unwrap_or(""))?;
            wide(f, 14, slice.entry)?;
            row(f)?;
        }

        if crate::dataset::table_wanted(options, "macho_segments") {
            let g = builders.builder("macho_segments")?;
            for (segment_idx, segment) in slice.segments.iter().enumerate() {
                u(g, 1, file_id)?;
                u(g, 2, slice_idx)?;
                u(g, 3, segment_idx as u32)?;
                text(g, 4, &segment.name)?;
                wide(g, 5, segment.vmaddr)?;
                wide(g, 6, segment.vmsize)?;
                wide(g, 7, segment.fileoff)?;
                wide(g, 8, segment.filesize)?;
                u(g, 9, segment.maxprot)?;
                u(g, 10, segment.initprot)?;
                u(g, 11, segment.nsects)?;
                u(g, 12, segment.flags)?;
                row(g)?;
            }
        }

        if crate::dataset::table_wanted(options, "macho_sections") {
            let s = builders.builder("macho_sections")?;
            for (section_idx, section) in slice.sections.iter().enumerate() {
                u(s, 1, file_id)?;
                u(s, 2, slice_idx)?;
                u(s, 3, section_idx as u32)?;
                u(s, 4, section.segment_idx)?;
                text(s, 5, &section.segment_name)?;
                text(s, 6, &section.name)?;
                wide(s, 7, section.addr)?;
                wide(s, 8, section.size)?;
                wide(s, 9, section.offset)?;
                u(s, 10, section.align)?;
                u(s, 11, section.reloff)?;
                u(s, 12, section.nreloc)?;
                u(s, 13, section.flags)?;
                row(s)?;
            }
        }

        if crate::dataset::table_wanted(options, "macho_symbols") {
            let y = builders.builder("macho_symbols")?;
            for (symbol_idx, symbol) in slice.symbols.iter().enumerate() {
                u(y, 1, file_id)?;
                u(y, 2, slice_idx)?;
                u(y, 3, symbol_idx as u32)?;
                text(y, 4, macho.symbol_name(symbol))?;
                wide(y, 5, symbol.value)?;
                text(y, 6, &crate::macho::parser::symbol_type_name(symbol.n_type))?;
                text(y, 7, crate::macho::parser::symbol_binding(symbol.n_type))?;
                let section_name = match (symbol.stab, symbol.section_idx) {
                    (false, idx) if idx >= 0 => slice
                        .sections
                        .get(idx as usize)
                        .map(|section| section.name.clone())
                        .unwrap_or_default(),
                    (false, _) if symbol.n_type & 0x0e == 0x2 => "ABS".to_string(),
                    _ => String::new(),
                };
                text(y, 8, &section_name)?;
                // 0-based index into macho_sections for SECT symbols, -1 for
                // undefined/absolute/stab symbols.
                y.bind_i64(9, symbol.section_idx)?;
                u(y, 10, u32::from(symbol.undefined))?;
                u(y, 11, u32::from(symbol.stab))?;
                row(y)?;
            }
        }
    }
    Ok(())
}

/// Render a 16-byte UUID in canonical 8-4-4-4-12 hex form.
fn render_uuid(uuid: &[u8; 16]) -> String {
    let hex: String = uuid.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count_of(connection: &Connection, sql: &str) -> i64 {
        let result = connection.query_batch(sql, 0, 10).unwrap();
        match result
            .first()
            .and_then(|statement| statement.rows.first())
            .and_then(|row| row.first())
        {
            Some(crate::shared::sqlite::Value::Int64(value)) => *value,
            other => panic!("unexpected count for {sql}: {other:?}"),
        }
    }

    #[test]
    fn lazy_counts_match_eager_and_materialize() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal_univ.dylib");
        let options = crate::dataset::LoadOptions::full();
        let lazy = open_lazy(std::slice::from_ref(&path), options.clone()).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "macho_files",
            "macho_sections",
            "macho_segments",
            "macho_symbols",
        ] {
            let sql = format!("select count(*) from {table}");
            assert_eq!(
                count_of(&lazy.connection, &sql),
                count_of(&eager.connection, &sql),
                "{table} row counts differ"
            );
        }
        // Column access materializes the lazy tables.
        let rows = lazy
            .connection
            .query_batch("select name from macho_symbols limit 1", 0, 10)
            .unwrap();
        assert!(
            !rows.is_empty(),
            "materialized macho_symbols returned no rows"
        );
    }

    #[test]
    fn streaming_cache_matches_eager_counts() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal_univ.dylib");
        let dir = std::env::temp_dir().join(format!("quarry-macho-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "macho_files",
            "macho_sections",
            "macho_segments",
            "macho_symbols",
        ] {
            let sql = format!("select count(*) from {table}");
            assert_eq!(
                count_of(&cached, &sql),
                count_of(&eager.connection, &sql),
                "{table} row counts differ"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
