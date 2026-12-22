//! ELF relational schema and loader.
//!
//! Tables expose the structural metadata of native binaries (file header,
//! sections, program headers, symbols, relocations, dynamic tags) so agents
//! can triage ELF inputs with SQL. There is no disassembly: `decode` is not
//! supported for ELF inputs and says so explicitly.
//!
//! Rows land in column vectors and register as virtual tables — the same
//! shape the DEX loader uses — so building a dataset costs vector pushes
//! instead of one SQLite insert per row.

pub mod parser;

use crate::elf::parser::ElfFile;
use crate::error::{QuarryError, Result, err};
use crate::shared::database::Database;
use crate::shared::mapped::MappedFile;
use crate::shared::sqlite::{Connection, Statement};
use crate::shared::table::{TableSet, TableSpec};
use crate::shared::vtab::{SharedBuild, Sink, TableData, register_lazy_table, row, text, u, wide};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const ELF_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "elf_files",
        columns: "file_id UInt32,source_path Utf8,entry_name Utf8,class UInt32,endian Utf8,type Utf8,machine Utf8,os_abi UInt32,elf_version UInt32,entry UInt64,flags UInt64,section_count UInt32,segment_count UInt32",
    },
    TableSpec {
        name: "elf_sections",
        columns: "file_id UInt32,section_idx UInt32,name Utf8,type Utf8,flags UInt64,addr UInt64,offset UInt64,size UInt64,link UInt32,info UInt32,addralign UInt64,entsize UInt64",
    },
    TableSpec {
        name: "elf_segments",
        columns: "file_id UInt32,segment_idx UInt32,type Utf8,flags UInt32,offset UInt64,vaddr UInt64,paddr UInt64,filesz UInt64,memsz UInt64,align UInt64",
    },
    TableSpec {
        name: "elf_symbols",
        columns: "file_id UInt32,symbol_idx UInt32,table_name Utf8,section_idx UInt32,name Utf8,value UInt64,size UInt64,bind Utf8,type Utf8,visibility Utf8,shndx Utf8,undefined UInt32",
    },
    TableSpec {
        name: "elf_relocations",
        columns: "file_id UInt32,reloc_idx UInt32,source Utf8,section Utf8,section_idx UInt32,offset UInt64,type UInt32,table_name Utf8,symbol_idx UInt32,symbol Utf8,addend Int64",
    },
    TableSpec {
        name: "elf_dynamic",
        columns: "file_id UInt32,entry_idx UInt32,tag Utf8,value UInt64,name Utf8",
    },
];

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    let started = std::time::Instant::now();
    let connection = Connection::memory()?;
    let result = (|| -> Result<()> {
        let mut builders = TableSet::new(ELF_TABLES);
        for (file_id, path) in paths.iter().enumerate() {
            let file_started = std::time::Instant::now();
            let mapped = crate::shared::mapped::MappedFile::open(path)?;
            let bytes = mapped.bytes();
            let read_done = file_started.elapsed();
            // Selective loading: only walk the heavy optional tables the
            // query actually names (the header, sections and segments are
            // always parsed — they are small). Relocation symbol names
            // resolve through the symbol tables, so asking for relocations
            // implies parsing symbols.
            let want_relocations = crate::dataset::table_wanted(&options, "elf_relocations");
            let parts = crate::elf::parser::PartMask {
                symbols: crate::dataset::table_wanted(&options, "elf_symbols") || want_relocations,
                relocations: want_relocations,
                dynamic: crate::dataset::table_wanted(&options, "elf_dynamic"),
            };
            let elf = ElfFile::parse_with(bytes, parts)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            let parse_done = file_started.elapsed();
            insert_elf(&mut builders, file_id as u32, path, &elf, &options)?;
            if timing {
                eprintln!(
                    "elf timing: read={:.3}s parse={:.3}s build={:.3}s",
                    read_done.as_secs_f64(),
                    (parse_done - read_done).as_secs_f64(),
                    (file_started.elapsed() - parse_done).as_secs_f64(),
                );
            }
        }
        builders.register(&connection)?;
        if timing {
            eprintln!("elf timing: total={:.3}s", started.elapsed().as_secs_f64());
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

/// Entry counts derivable from the ELF header, section headers and program
/// headers alone — the cheap half of a lazy open.
struct HeaderCounts {
    symbols: usize,
    relocations: usize,
    sections: usize,
    segments: usize,
}

/// Sum the counts across every input. A corrupt ELF still errors eagerly
/// (the recipe hits the same parse the eager loader runs); only shapes
/// whose counts cannot be derived fall back to materializing on access.
fn header_counts(paths: &[PathBuf]) -> Result<Option<HeaderCounts>> {
    // SHT_SYMTAB / SHT_DYNSYM / SHT_REL / SHT_RELA.
    const SHT_SYMTAB: u32 = 2;
    const SHT_DYNSYM: u32 = 11;
    const SHT_REL: u32 = 4;
    const SHT_RELA: u32 = 9;
    let mut totals = HeaderCounts {
        symbols: 0,
        relocations: 0,
        sections: 0,
        segments: 0,
    };
    for path in paths {
        let mapped = MappedFile::open(path)?;
        let parts = crate::elf::parser::PartMask {
            symbols: false,
            relocations: false,
            dynamic: false,
        };
        let elf = ElfFile::parse_with(mapped.bytes(), parts)
            .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
        totals.sections += elf.sections.len();
        totals.segments += elf.segments.len();
        for section in &elf.sections {
            if section.entsize == 0 {
                return Ok(None);
            }
            match section.sec_type {
                SHT_SYMTAB | SHT_DYNSYM => {
                    totals.symbols += (section.size / section.entsize) as usize;
                }
                SHT_REL | SHT_RELA => {
                    totals.relocations += (section.size / section.entsize) as usize;
                }
                _ => {}
            }
        }
    }
    Ok(Some(totals))
}

/// Row counts for the lazy tables: the options-excluded tables are empty,
/// the header-derivable ones answer from the counts, everything else
/// materializes on access.
fn lazy_row_counts(
    counts: Option<&HeaderCounts>,
    files: usize,
    options: &crate::dataset::LoadOptions,
) -> HashMap<&'static str, usize> {
    let mut row_counts: HashMap<&'static str, usize> = HashMap::new();
    for spec in ELF_TABLES {
        if !crate::dataset::table_wanted(options, spec.name) {
            row_counts.insert(spec.name, 0);
        }
    }
    if crate::dataset::table_wanted(options, "elf_files") {
        row_counts.insert("elf_files", files);
    }
    if let Some(counts) = counts {
        if crate::dataset::table_wanted(options, "elf_symbols") {
            row_counts.insert("elf_symbols", counts.symbols);
        }
        if crate::dataset::table_wanted(options, "elf_relocations") {
            row_counts.insert("elf_relocations", counts.relocations);
        }
        if crate::dataset::table_wanted(options, "elf_sections") {
            row_counts.insert("elf_sections", counts.sections);
        }
        if crate::dataset::table_wanted(options, "elf_segments") {
            row_counts.insert("elf_segments", counts.segments);
        }
    }
    row_counts
}

/// Open a one-shot query dataset whose tables build lazily: counts derived
/// from the ELF and section headers answer scans that never read a cell,
/// and the first cell access runs the full parse-and-build once through
/// the shared memoized recipe.
pub fn open_lazy(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let connection = Connection::memory()?;
    let counts = header_counts(paths)?;
    let row_counts = lazy_row_counts(counts.as_ref(), paths.len(), &options);
    let include_views = options.include_views;
    let paths = Arc::new(paths.to_vec());
    let build = SharedBuild::new(Box::new(move || -> Result<Vec<Arc<TableData>>> {
        let mut set = TableSet::new(ELF_TABLES);
        for (file_id, path) in paths.iter().enumerate() {
            let mapped = MappedFile::open(path)?;
            let want_relocations = crate::dataset::table_wanted(&options, "elf_relocations");
            let parts = crate::elf::parser::PartMask {
                symbols: crate::dataset::table_wanted(&options, "elf_symbols") || want_relocations,
                relocations: want_relocations,
                dynamic: crate::dataset::table_wanted(&options, "elf_dynamic"),
            };
            let elf = ElfFile::parse_with(mapped.bytes(), parts)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_elf(&mut set, file_id as u32, path, &elf, &options)?;
        }
        set.into_tables()
    }));
    for (index, spec) in ELF_TABLES.iter().enumerate() {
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
        crate::unified::create_views(&connection, crate::dataset::Format::Elf)?;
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
/// through positional INSERTs — the ELF counterpart of the DEX cache path.
/// Peak memory stays at parse size instead of the full symbol tables.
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
    for spec in ELF_TABLES {
        connection.execute(&format!(
            "CREATE TABLE \"{}\" ({})",
            spec.name, spec.columns
        ))?;
    }
    crate::unified::create_views(&connection, crate::dataset::Format::Elf)?;
    let result = (|| -> Result<()> {
        let mut set = TableSet::<Statement>::streaming(&connection, ELF_TABLES)?;
        for (file_id, path) in paths.iter().enumerate() {
            let mapped = MappedFile::open(path)?;
            let want_relocations = crate::dataset::table_wanted(options, "elf_relocations");
            let parts = crate::elf::parser::PartMask {
                symbols: crate::dataset::table_wanted(options, "elf_symbols") || want_relocations,
                relocations: want_relocations,
                dynamic: crate::dataset::table_wanted(options, "elf_dynamic"),
            };
            let elf = ElfFile::parse_with(mapped.bytes(), parts)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_elf(&mut set, file_id as u32, path, &elf, options)?;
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

fn insert_elf<B: Sink>(
    builders: &mut TableSet<B>,
    file_id: u32,
    path: &Path,
    elf: &ElfFile,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let source = path.display().to_string();
    let entry = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if crate::dataset::table_wanted(options, "elf_files") {
        let f = builders.builder("elf_files")?;
        u(f, 1, file_id)?;
        text(f, 2, &source)?;
        text(f, 3, &entry)?;
        u(f, 4, u32::from(elf.class))?;
        text(f, 5, if elf.little { "little" } else { "big" })?;
        text(f, 6, &elf.type_name())?;
        text(f, 7, &elf.machine_name())?;
        u(f, 8, u32::from(elf.os_abi))?;
        u(f, 9, elf.version)?;
        wide(f, 10, elf.entry)?;
        wide(f, 11, elf.flags)?;
        u(f, 12, elf.sections.len() as u32)?;
        u(f, 13, elf.segments.len() as u32)?;
        row(f)?;
    }

    if crate::dataset::table_wanted(options, "elf_sections") {
        let s = builders.builder("elf_sections")?;
        for (section_idx, section) in elf.sections.iter().enumerate() {
            u(s, 1, file_id)?;
            u(s, 2, section_idx as u32)?;
            text(s, 3, &section.name)?;
            text(s, 4, &elf.section_type_name(section.sec_type))?;
            wide(s, 5, section.flags)?;
            wide(s, 6, section.addr)?;
            wide(s, 7, section.offset)?;
            wide(s, 8, section.size)?;
            u(s, 9, section.link)?;
            u(s, 10, section.info)?;
            wide(s, 11, section.addralign)?;
            wide(s, 12, section.entsize)?;
            row(s)?;
        }
    }

    if crate::dataset::table_wanted(options, "elf_segments") {
        let g = builders.builder("elf_segments")?;
        for (segment_idx, segment) in elf.segments.iter().enumerate() {
            u(g, 1, file_id)?;
            u(g, 2, segment_idx as u32)?;
            text(g, 3, &elf.segment_type_name(segment.seg_type))?;
            u(g, 4, segment.flags)?;
            wide(g, 5, segment.offset)?;
            wide(g, 6, segment.vaddr)?;
            wide(g, 7, segment.paddr)?;
            wide(g, 8, segment.filesz)?;
            wide(g, 9, segment.memsz)?;
            wide(g, 10, segment.align)?;
            row(g)?;
        }
    }

    if crate::dataset::table_wanted(options, "elf_symbols") {
        let y = builders.builder("elf_symbols")?;
        for table in &elf.symbol_tables {
            for (symbol_idx, symbol) in table.symbols.iter().enumerate() {
                u(y, 1, file_id)?;
                u(y, 2, symbol_idx as u32)?;
                // The column is table_name because TABLE is a reserved SQL keyword.
                text(y, 3, table.table)?;
                u(y, 4, table.section_idx)?;
                text(y, 5, elf.symbol_name(symbol))?;
                wide(y, 6, symbol.value)?;
                wide(y, 7, symbol.size)?;
                text(y, 8, &elf.symbol_bind_name(symbol.bind))?;
                text(y, 9, &elf.symbol_type_name(symbol.sym_type))?;
                text(y, 10, &elf.symbol_visibility_name(symbol.visibility))?;
                text(y, 11, &symbol.shndx_name)?;
                u(y, 12, u32::from(symbol.shndx == 0))?;
                row(y)?;
            }
        }
    }

    if crate::dataset::table_wanted(options, "elf_relocations") {
        let c = builders.builder("elf_relocations")?;
        for group in &elf.relocations {
            // Symbol names resolve here (once per group) instead of being cloned
            // into every entry during the parse walk.
            let symtab = elf
                .symbol_tables
                .iter()
                .find(|table| table.section_idx == group.symtab_section_idx);
            for (reloc_idx, reloc) in group.entries.iter().enumerate() {
                u(c, 1, file_id)?;
                u(c, 2, reloc_idx as u32)?;
                text(c, 3, &group.source_name)?;
                text(c, 4, &group.target_name)?;
                u(c, 5, group.target_section_idx)?;
                wide(c, 6, reloc.offset)?;
                u(c, 7, reloc.sym_type)?;
                text(c, 8, &group.symtab)?;
                u(c, 9, reloc.sym_idx)?;
                let symbol = symtab
                    .and_then(|table| {
                        table
                            .symbols
                            .get(usize::try_from(reloc.sym_idx).unwrap_or(usize::MAX))
                    })
                    .map(|symbol| elf.symbol_name(symbol))
                    .unwrap_or("");
                text(c, 10, symbol)?;
                match reloc.addend {
                    Some(addend) => c.bind_i64(11, addend)?,
                    None => c.bind_null(11)?,
                }
                row(c)?;
            }
        }
    }

    if crate::dataset::table_wanted(options, "elf_dynamic") {
        let d = builders.builder("elf_dynamic")?;
        for (entry_idx, entry) in elf.dynamic.iter().enumerate() {
            u(d, 1, file_id)?;
            u(d, 2, entry_idx as u32)?;
            text(d, 3, &elf.dynamic_tag_name(entry.tag))?;
            wide(d, 4, entry.value)?;
            text(d, 5, &entry.name)?;
            row(d)?;
        }
    }
    Ok(())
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
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal.so");
        let options = crate::dataset::LoadOptions::full();
        let lazy = open_lazy(std::slice::from_ref(&path), options.clone()).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "elf_files",
            "elf_sections",
            "elf_segments",
            "elf_symbols",
            "elf_relocations",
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
            .query_batch("select name from elf_symbols limit 1", 0, 10)
            .unwrap();
        assert!(
            !rows.is_empty(),
            "materialized elf_symbols returned no rows"
        );
    }

    #[test]
    fn streaming_cache_matches_eager_counts() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal.so");
        let dir = std::env::temp_dir().join(format!("quarry-elf-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "elf_files",
            "elf_sections",
            "elf_segments",
            "elf_symbols",
            "elf_relocations",
            "elf_dynamic",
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
