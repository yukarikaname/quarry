//! DEX relational schema and APK-to-SQLite dataset loader.

pub mod arsc;
pub mod axml;
pub mod dex;
pub mod manifest;
pub mod smali;

use crate::android::arsc::Arsc;
use crate::android::dex::{
    Code, DebugLocalKind, Dex, DexHeaderLite, EncodedMethod, NO_INDEX, decode_debug_info,
    is_dex041_container, split_dex_container,
};
use crate::error::{QuarryError, Result, err};
use crate::shared::archive::{
    DexInput, ManifestInput, inflate_prefix, is_dex_entry, local_data_start, read_inputs, zip_scan,
};
use crate::shared::database::Database;
use crate::shared::mapped::MappedFile;
use crate::shared::sqlite::{Connection, Statement};
use crate::shared::table::TableSpec;
use crate::shared::vtab::{
    SharedBuild, Sink, TableData, VecBuilder, built_table, optional_text, optional_u,
    register_lazy_table, row, text, u,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const TABLES: &[TableSpec] = &[
    TableSpec {
        name: "dex_files",
        columns: "file_id UInt32,string_pool_id UInt32,source_path Utf8,entry_name Utf8,byte_len UInt64,dex_version Utf8,checksum UInt32,signature_hex Utf8,file_size UInt32,header_size UInt32,endian_tag UInt32",
    },
    TableSpec {
        name: "strings",
        columns: "string_pool_id UInt32,string_idx UInt32,value Utf8View",
    },
    TableSpec {
        name: "types",
        columns: "file_id UInt32,type_idx UInt32,descriptor Utf8,type_name Utf8",
    },
    TableSpec {
        name: "protos",
        columns: "file_id UInt32,proto_idx UInt32,shorty Utf8,return_type_idx UInt32,return_descriptor Utf8,param_count UInt32,param_descriptors Utf8",
    },
    TableSpec {
        name: "proto_params",
        columns: "file_id UInt32,proto_idx UInt32,ordinal UInt32,type_idx UInt32,descriptor Utf8",
    },
    TableSpec {
        name: "fields",
        columns: "file_id UInt32,field_idx UInt32,class_idx UInt32,class_descriptor Utf8View,type_idx UInt32,field_type Utf8View,name Utf8View,descriptor Utf8View",
    },
    TableSpec {
        name: "methods",
        columns: "file_id UInt32,method_idx UInt32,class_idx UInt32,class_descriptor Utf8View,proto_idx UInt32,name Utf8View,descriptor Utf8View,return_descriptor Utf8View,param_count UInt32,param_descriptors Utf8View,access_flags UInt32,opcode_count UInt32,opcode_hex Utf8View,method_kind Utf8",
    },
    TableSpec {
        name: "classes",
        columns: "file_id UInt32,class_def_idx UInt32,class_idx UInt32,descriptor Utf8,access_flags UInt32,superclass_descriptor Utf8,interface_count UInt32,source_file Utf8",
    },
    TableSpec {
        name: "class_interfaces",
        columns: "file_id UInt32,class_idx UInt32,ordinal UInt32,interface_type_idx UInt32,interface_descriptor Utf8",
    },
    TableSpec {
        name: "class_fields",
        columns: "file_id UInt32,class_idx UInt32,class_descriptor Utf8,field_idx UInt32,field_name Utf8,field_descriptor Utf8,kind Utf8,access_flags UInt32",
    },
    TableSpec {
        name: "class_methods",
        columns: "file_id UInt32,class_idx UInt32,class_descriptor Utf8,method_idx UInt32,method_name Utf8,method_descriptor Utf8,kind Utf8,access_flags UInt32",
    },
    TableSpec {
        name: "method_strings",
        columns: "method Utf8View,method_class Utf8View,method_name Utf8View,value Utf8View,file_id UInt32,class_idx UInt32,method_idx UInt32,string_idx UInt32",
    },
    TableSpec {
        name: "method_calls",
        columns: "method Utf8View,method_class Utf8View,method_name Utf8View,callee Utf8View,callee_class Utf8View,callee_name Utf8View,file_id UInt32,class_idx UInt32,method_idx UInt32,callee_method_idx UInt32",
    },
    TableSpec {
        name: "method_field_accesses",
        columns: "method Utf8View,method_class Utf8View,method_name Utf8View,field Utf8View,field_class Utf8View,field_name Utf8View,field_type Utf8View,using_type Utf8,file_id UInt32,class_idx UInt32,method_idx UInt32,field_idx UInt32",
    },
    TableSpec {
        name: "method_used_types",
        columns: "method Utf8View,method_class Utf8View,method_name Utf8View,type_descriptor Utf8View,type_name Utf8View,file_id UInt32,class_idx UInt32,method_idx UInt32,type_idx UInt32",
    },
    TableSpec {
        name: "method_refs",
        columns: "file_id UInt32,class_idx UInt32,method_idx UInt32,index_kind Utf8,\"index\" UInt32,using_type Utf8",
    },
    TableSpec {
        name: "method_numbers",
        columns: "file_id UInt32,class_idx UInt32,method_idx UInt32,opcode UInt32,number_type Utf8,long_value Int64,double_value Float64",
    },
    TableSpec {
        name: "method_opcodes",
        columns: "file_id UInt32,method_idx UInt32,opcode_count UInt32,opcode_hex Utf8View",
    },
    TableSpec {
        name: "code_items",
        columns: "file_id UInt32,method_idx UInt32,code_off UInt32,registers_size UInt32,ins_size UInt32,outs_size UInt32,tries_size UInt32,debug_info_off UInt32,insns_size UInt32,insns_off UInt32,tries_off UInt32,handlers_off UInt32",
    },
    TableSpec {
        name: "try_items",
        columns: "file_id UInt32,method_idx UInt32,try_idx UInt32,start_addr UInt32,insn_count UInt32,handler_off UInt32",
    },
    TableSpec {
        name: "catch_handlers",
        columns: "file_id UInt32,method_idx UInt32,handler_idx UInt32,handler_off UInt32,ordinal UInt32,type_idx UInt32,addr UInt32,is_catch_all UInt32",
    },
    TableSpec {
        name: "debug_line_entries",
        columns: "file_id UInt32,method_idx UInt32,address UInt32,line UInt32,source_file Utf8",
    },
    TableSpec {
        name: "debug_locals",
        columns: "file_id UInt32,method_idx UInt32,register UInt32,kind Utf8,name Utf8,type_descriptor Utf8,signature Utf8,start_address UInt32,end_address UInt32",
    },
    TableSpec {
        name: "arsc_packages",
        columns: "file_id UInt32,package_id UInt32,name Utf8",
    },
    TableSpec {
        name: "arsc_types",
        columns: "file_id UInt32,package_id UInt32,type_id UInt32,type_name Utf8,entry_count UInt32",
    },
    TableSpec {
        name: "arsc_resources",
        columns: "file_id UInt32,resource_id UInt32,package_id UInt32,type_id UInt32,type_name Utf8,name Utf8,data_type UInt32,data UInt32,value Utf8",
    },
    TableSpec {
        name: "manifest",
        columns: "file_id UInt32,source_path Utf8,package Utf8,version_code UInt32,version_name Utf8,min_sdk UInt32,target_sdk UInt32,max_sdk UInt32,debuggable UInt32",
    },
    TableSpec {
        name: "manifest_permissions",
        columns: "file_id UInt32,ordinal UInt32,name Utf8,max_sdk UInt32",
    },
    TableSpec {
        name: "manifest_components",
        columns: "file_id UInt32,ordinal UInt32,kind Utf8,name Utf8,exported UInt32,permission Utf8,process Utf8,enabled UInt32,authorities Utf8,line UInt32",
    },
    TableSpec {
        name: "manifest_filters",
        columns: "file_id UInt32,component_ordinal UInt32,filter_ordinal UInt32,ordinal UInt32,kind Utf8,value Utf8",
    },
    TableSpec {
        name: "manifest_filter_data",
        columns: "file_id UInt32,component_ordinal UInt32,filter_ordinal UInt32,ordinal UInt32,scheme Utf8,host Utf8,port Utf8,path Utf8,path_pattern Utf8,path_prefix Utf8,mime_type Utf8",
    },
    TableSpec {
        name: "manifest_metadata",
        columns: "file_id UInt32,owner_kind Utf8,owner_ordinal UInt32,name Utf8,value Utf8",
    },
    TableSpec {
        name: "manifest_query_intents",
        columns: "file_id UInt32,intent_ordinal UInt32,ordinal UInt32,kind Utf8,value Utf8",
    },
];

/// Expand any version 041 DEX containers in `dexes` into their individual
/// logical DEX inputs. Non-container inputs pass through untouched.
fn expand_dex_containers(dexes: Vec<DexInput>) -> Vec<DexInput> {
    let mut out = Vec::new();
    for input in dexes {
        if !is_dex041_container(&input.bytes) {
            out.push(input);
            continue;
        }
        for bytes in split_dex_container(&input.bytes) {
            out.push(DexInput {
                source_path: input.source_path.clone(),
                entry_name: input.entry_name.clone(),
                bytes,
            });
        }
    }
    out
}

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    let started = std::time::Instant::now();
    let connection = Connection::memory()?;
    connection.configure_bulk_load()?;
    let read = read_inputs(paths)?;
    let read_done = started.elapsed();
    // A version 041 container packs several logical DEX files into one entry;
    // expand each into its own file so every logical DEX gets a file_id.
    let inputs = expand_dex_containers(read.dexes);
    let (builders, parsed) = build_dataset(&inputs, &read.manifests, &read.arsc, &options)?;
    let build_done = started.elapsed();
    builders.register(&connection)?;
    if timing {
        let total = started.elapsed();
        eprintln!(
            "timing: read={:.3}s build={:.3}s register={:.3}s",
            read_done.as_secs_f64(),
            (build_done - read_done).as_secs_f64(),
            (total - build_done).as_secs_f64(),
        );
    }
    let retained = if options.retain_code {
        parsed
    } else {
        Vec::new()
    };
    Ok(Database {
        connection,
        path: None,
        android: Some(retained),
        jvm: None,
        android_source: Some(inputs),
        jvm_source: None,
        wasm: None,
        spirv: None,
        python: None,
        dotnet: None,
        dotnet_source: None,
    })
}

/// Expand, parse and build every table for the read inputs — the shared
/// body of the eager loader and the lazy recipe. Returns the builders and
/// the parsed DEXes; the eager loader retains the latter when asked.
fn build_dataset(
    inputs: &[DexInput],
    manifests: &[Option<ManifestInput>],
    arsc: &Option<Vec<u8>>,
    options: &crate::dataset::LoadOptions,
) -> Result<(DexBuilders, Vec<Dex>)> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    // Every input DEX is one task: parsing fans out across all cores instead
    // of four chunk lanes with serial files inside each.
    let sequential = std::env::var_os("QUARRY_SEQUENTIAL").is_some();
    let large_single = inputs.len() == 1
        && !sequential
        && options.prepare_code
        && inputs[0].bytes.len() >= 2_000_000;
    let parse_started = std::time::Instant::now();
    let parsed = parse_inputs(inputs, options)?;
    let parse_done = parse_started.elapsed();
    let build_started = std::time::Instant::now();
    let mut builders = DexBuilders::new();
    if large_single && parsed[0].classes.len() >= 2048 {
        // Single large file: split the class-driven tables across threads.
        build_file_parallel(&mut builders, 0, &inputs[0], &parsed[0], options)?;
    } else if sequential || inputs.len() < 2 {
        for (file_id, (input, dex)) in inputs.iter().zip(parsed.iter()).enumerate() {
            insert_dex(&mut builders, file_id as u32, input, dex, options)?;
        }
    } else {
        let tasks: Vec<(u32, &DexInput, &Dex)> = inputs
            .iter()
            .zip(parsed.iter())
            .enumerate()
            .map(|(file_id, (input, dex))| (file_id as u32, input, dex))
            .collect();
        let parts = crate::shared::parallel::try_map(&tasks, |(file_id, input, dex)| {
            let mut part = DexBuilders::new();
            insert_dex(&mut part, *file_id, input, dex, options)?;
            Ok(part)
        })?;
        for part in parts {
            builders.merge_from(part);
        }
    }
    let build_done = build_started.elapsed();
    if options.include_manifest {
        for (apk_index, manifest) in manifests.iter().enumerate() {
            if let Some(input) = manifest {
                let doc = crate::android::manifest::parse_manifest(&input.bytes)?;
                insert_manifest(&mut builders, apk_index as u32, &input.source_path, &doc)?;
            }
        }
    }
    if options.include_arsc {
        if let Some(arsc_bytes) = arsc {
            insert_arsc(&mut builders, 0, arsc_bytes)?;
        }
    }
    if timing {
        eprintln!(
            "dex timing: parse={:.3}s build={:.3}s",
            parse_done.as_secs_f64(),
            build_done.as_secs_f64(),
        );
    }
    Ok((builders, parsed))
}

/// Entry counts summed from the DEX headers — the cheap half of a lazy
/// open. `None` means the counts cannot be trusted (a 041 container, a
/// truncated stream, a size mismatch) and every table materializes on
/// access, exactly like the eager loader.
struct HeaderTotals {
    methods: usize,
    fields: usize,
    types: usize,
    protos: usize,
    strings: usize,
}

impl HeaderTotals {
    fn add(&mut self, header: &DexHeaderLite) {
        self.methods += header.method_ids_size as usize;
        self.fields += header.field_ids_size as usize;
        self.types += header.type_ids_size as usize;
        self.protos += header.proto_ids_size as usize;
        self.strings += header.string_ids_size as usize;
    }
}

/// Sum the DEX header entry counts across every input. Corrupt inputs
/// still error eagerly — the recipe hits the same parse the eager loader
/// runs; only count-derivation problems fall back to `None`.
fn header_counts(paths: &[PathBuf]) -> Result<Option<HeaderTotals>> {
    const PREFIX: usize = 256;
    let mut totals = HeaderTotals {
        methods: 0,
        fields: 0,
        types: 0,
        protos: 0,
        strings: 0,
    };
    for path in paths {
        let mapped = MappedFile::open(path)?;
        let bytes = mapped.bytes();
        if bytes.starts_with(b"dex\n") {
            if bytes.len() >= 112 && &bytes[4..7] == b"041" {
                return Ok(None);
            }
            let header = DexHeaderLite::parse(bytes)?;
            if header.file_size as usize != bytes.len() {
                return Ok(None);
            }
            totals.add(&header);
        } else if bytes.starts_with(b"PK\x03\x04") {
            let mut dex_entries = 0;
            let mut ipa_payload = false;
            for entry in zip_scan(bytes)? {
                if entry.name.starts_with("Payload/") {
                    ipa_payload = true;
                }
                if !is_dex_entry(&entry.name) {
                    continue;
                }
                dex_entries += 1;
                let start = local_data_start(bytes, entry.local)?;
                let Some(end) = start.checked_add(entry.compressed) else {
                    return Ok(None);
                };
                if end > bytes.len() {
                    return Ok(None);
                }
                // Header-driven counts need the first bytes of the stream
                // only; inflating whole members is what a count(*) never
                // reads back.
                let (prefix, valid) = match entry.method {
                    0 => {
                        let take = entry.compressed.min(PREFIX);
                        (bytes[start..start + take].to_vec(), take)
                    }
                    8 => inflate_prefix(&bytes[start..end], PREFIX)?,
                    _ => return Ok(None),
                };
                if valid < 112 || &prefix[4..7] == b"041" {
                    return Ok(None);
                }
                let header = DexHeaderLite::parse(&prefix)?;
                if header.file_size as usize != entry.uncompressed {
                    return Ok(None);
                }
                totals.add(&header);
            }
            if dex_entries == 0 {
                // Mirror read_inputs: an IPA bundle or a DEX-less ZIP is an
                // explicit error, and a lazy open must say so up front — a
                // scan that never reads a cell would otherwise answer 0.
                if ipa_payload {
                    return err(
                        "iOS app bundle (IPA) detected — quarry does not extract IPA containers yet; unzip the bundle and open the Mach-O binaries in Payload/*.app directly (Mach-O is parsed natively)",
                    );
                }
                return err("no readable DEX members found in input");
            }
        } else {
            return Ok(None);
        }
    }
    Ok(Some(totals))
}

/// Row counts for the lazy tables: the options-excluded tables are empty
/// no matter what the headers say; the index-driven tables answer from the
/// header sums when they are trustworthy.
fn lazy_row_counts(
    counts: Option<&HeaderTotals>,
    options: &crate::dataset::LoadOptions,
) -> HashMap<&'static str, usize> {
    let mut row_counts: HashMap<&'static str, usize> = HashMap::new();
    if !options.include_methods {
        row_counts.insert("methods", 0);
    }
    if !options.include_method_opcodes {
        row_counts.insert("method_opcodes", 0);
    }
    if !options.include_fields {
        row_counts.insert("fields", 0);
    }
    if !options.include_types {
        row_counts.insert("types", 0);
    }
    if !options.include_protos {
        row_counts.insert("protos", 0);
    }
    if !options.include_strings {
        row_counts.insert("strings", 0);
    }
    if !options.include_manifest {
        for name in [
            "manifest",
            "manifest_permissions",
            "manifest_components",
            "manifest_filters",
            "manifest_filter_data",
            "manifest_metadata",
            "manifest_query_intents",
        ] {
            row_counts.insert(name, 0);
        }
    }
    if !options.include_arsc {
        for name in ["arsc_packages", "arsc_types", "arsc_resources"] {
            row_counts.insert(name, 0);
        }
    }
    if let Some(counts) = counts {
        if options.include_methods {
            row_counts.insert("methods", counts.methods);
        }
        if options.include_method_opcodes {
            row_counts.insert("method_opcodes", counts.methods);
        }
        if options.include_fields {
            row_counts.insert("fields", counts.fields);
        }
        if options.include_types {
            row_counts.insert("types", counts.types);
        }
        if options.include_protos {
            row_counts.insert("protos", counts.protos);
        }
        if options.include_strings {
            row_counts.insert("strings", counts.strings);
        }
    }
    row_counts
}

/// Open a one-shot query dataset whose tables build lazily: cheap header
/// counts answer scans that never read a cell (`count(*)` and friends),
/// and the first cell access runs the full pipeline once through the
/// shared memoized recipe. Anything the headers cannot vouch for leaves
/// the table without a count — it then materializes on access, exactly
/// like the eager loader.
pub fn open_lazy(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let connection = Connection::memory()?;
    connection.configure_bulk_load()?;
    let counts = header_counts(paths)?;
    let row_counts = lazy_row_counts(counts.as_ref(), &options);
    let include_views = options.include_views;
    let paths = Arc::new(paths.to_vec());
    let build = SharedBuild::new(Box::new(move || -> Result<Vec<Arc<TableData>>> {
        let read = read_inputs(&paths)?;
        // A version 041 container packs several logical DEX files into one
        // entry; expand before building, exactly like the eager loader.
        let inputs = expand_dex_containers(read.dexes);
        let (builders, _parsed) = build_dataset(&inputs, &read.manifests, &read.arsc, &options)?;
        builders.into_tables()
    }));
    for (index, spec) in TABLES.iter().enumerate() {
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
        crate::unified::create_views(&connection, crate::dataset::Format::Android)?;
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

/// Parse every input DEX, fanning out across cores: one large file splits
/// string and class parsing across threads, several files parse one per task.
fn parse_inputs(inputs: &[DexInput], options: &crate::dataset::LoadOptions) -> Result<Vec<Dex>> {
    let sequential = std::env::var_os("QUARRY_SEQUENTIAL").is_some();
    let large_single = inputs.len() == 1
        && !sequential
        && options.prepare_code
        && inputs[0].bytes.len() >= 2_000_000;
    let parsed = if large_single {
        let threads = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(4);
        vec![
            Dex::parse_with_code_parallel(&inputs[0].bytes, options.prepare_code, threads)
                .map_err(|e| {
                    QuarryError(format!(
                        "{}!{}: {e}",
                        inputs[0].source_path, inputs[0].entry_name
                    ))
                })?,
        ]
    } else {
        crate::shared::parallel::try_map(inputs, |input| {
            Dex::parse_with_code(&input.bytes, options.prepare_code).map_err(|e| {
                QuarryError(format!("{}!{}: {e}", input.source_path, input.entry_name))
            })
        })?
    };
    Ok(parsed)
}

/// Build a persistent cache by streaming rows straight into the output file.
///
/// The interactive path accumulates every table as column vectors and
/// registers them as virtual tables; on a large app that holds gigabytes of
/// cells until the session ends. Here each builder field is a prepared
/// INSERT statement instead, so rows reach the file as they are decoded and
/// nothing row-shaped is retained: peak memory stays at parse size instead
/// of the size of the full dataset.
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
    for spec in TABLES {
        connection.execute(&format!(
            "CREATE TABLE \"{}\" ({})",
            spec.name, spec.columns
        ))?;
    }
    crate::unified::create_views(&connection, crate::dataset::Format::Android)?;
    let mut builders = DexBuilders::<Statement>::streaming(&connection)?;
    let result = (|| -> Result<()> {
        let read = read_inputs(paths)?;
        let inputs = expand_dex_containers(read.dexes);
        let parsed = parse_inputs(&inputs, options)?;
        for (file_id, (input, dex)) in inputs.iter().zip(parsed.iter()).enumerate() {
            insert_dex(&mut builders, file_id as u32, input, dex, options)?;
        }
        if options.include_manifest {
            for (apk_index, manifest) in read.manifests.iter().enumerate() {
                if let Some(input) = manifest {
                    let doc = crate::android::manifest::parse_manifest(&input.bytes)?;
                    insert_manifest(&mut builders, apk_index as u32, &input.source_path, &doc)?;
                }
            }
        }
        if options.include_arsc {
            if let Some(arsc_bytes) = &read.arsc {
                insert_arsc(&mut builders, 0, arsc_bytes)?;
            }
        }
        Ok(())
    })();
    if result.is_ok() {
        let _ = connection.execute("COMMIT");
    } else {
        let _ = connection.execute("ROLLBACK");
        // Unlink the partial file; the open connection's descriptors close
        // with the process and the inode disappears with them.
        drop(builders);
        let _ = std::fs::remove_file(output);
    }
    result
}

fn table_column_count(table: &str) -> usize {
    TABLES
        .iter()
        .find(|spec| spec.name == table)
        .expect("DEX table is declared")
        .columns
        .split(',')
        .count()
}

/// Positional INSERT for one cache table: parameters bind by column position,
/// matching the index-based bindings every loader already uses.
fn streaming_inserter(connection: &Connection, table: &str) -> Result<Statement> {
    let column_count = table_column_count(table);
    let placeholders = (1..=column_count)
        .map(|index| format!("?{index}"))
        .collect::<Vec<_>>()
        .join(",");
    connection.prepare(&format!("INSERT INTO \"{table}\" VALUES ({placeholders})"))
}

impl DexBuilders<Statement> {
    /// Prepare one positional INSERT per table; every builder field streams
    /// its rows straight into the file as they are decoded. The builders are
    /// write-only afterwards: finishing, merging or registering them does
    /// not apply.
    fn streaming(connection: &Connection) -> Result<Self> {
        Ok(Self {
            dex_files: streaming_inserter(connection, "dex_files")?,
            strings: streaming_inserter(connection, "strings")?,
            types: streaming_inserter(connection, "types")?,
            protos: streaming_inserter(connection, "protos")?,
            proto_params: streaming_inserter(connection, "proto_params")?,
            fields: streaming_inserter(connection, "fields")?,
            methods: streaming_inserter(connection, "methods")?,
            classes: streaming_inserter(connection, "classes")?,
            class_interfaces: streaming_inserter(connection, "class_interfaces")?,
            class_fields: streaming_inserter(connection, "class_fields")?,
            class_methods: streaming_inserter(connection, "class_methods")?,
            code_items: streaming_inserter(connection, "code_items")?,
            try_items: streaming_inserter(connection, "try_items")?,
            catch_handlers: streaming_inserter(connection, "catch_handlers")?,
            debug_lines: streaming_inserter(connection, "debug_line_entries")?,
            debug_locals: streaming_inserter(connection, "debug_locals")?,
            arsc_packages: streaming_inserter(connection, "arsc_packages")?,
            arsc_types: streaming_inserter(connection, "arsc_types")?,
            arsc_resources: streaming_inserter(connection, "arsc_resources")?,
            manifest: streaming_inserter(connection, "manifest")?,
            manifest_permissions: streaming_inserter(connection, "manifest_permissions")?,
            manifest_components: streaming_inserter(connection, "manifest_components")?,
            manifest_filters: streaming_inserter(connection, "manifest_filters")?,
            manifest_filter_data: streaming_inserter(connection, "manifest_filter_data")?,
            manifest_metadata: streaming_inserter(connection, "manifest_metadata")?,
            manifest_query_intents: streaming_inserter(connection, "manifest_query_intents")?,
            method_strings: streaming_inserter(connection, "method_strings")?,
            method_calls: streaming_inserter(connection, "method_calls")?,
            method_field_accesses: streaming_inserter(connection, "method_field_accesses")?,
            method_used_types: streaming_inserter(connection, "method_used_types")?,
            method_refs: streaming_inserter(connection, "method_refs")?,
            method_numbers: streaming_inserter(connection, "method_numbers")?,
            method_opcodes: streaming_inserter(connection, "method_opcodes")?,
        })
    }
}

/// Column builders for every DEX table, accumulated across all input files
/// and registered as virtual tables once loading finishes.
struct DexBuilders<B = VecBuilder> {
    dex_files: B,
    strings: B,
    types: B,
    protos: B,
    proto_params: B,
    fields: B,
    methods: B,
    classes: B,
    class_interfaces: B,
    class_fields: B,
    class_methods: B,
    code_items: B,
    try_items: B,
    catch_handlers: B,
    debug_lines: B,
    debug_locals: B,
    arsc_packages: B,
    arsc_types: B,
    arsc_resources: B,
    manifest: B,
    manifest_permissions: B,
    manifest_components: B,
    manifest_filters: B,
    manifest_filter_data: B,
    manifest_metadata: B,
    manifest_query_intents: B,
    method_strings: B,
    method_calls: B,
    method_field_accesses: B,
    method_used_types: B,
    method_refs: B,
    method_numbers: B,
    method_opcodes: B,
}

impl DexBuilders<VecBuilder> {
    fn new() -> Self {
        Self {
            dex_files: VecBuilder::new(table_column_count("dex_files")),
            strings: VecBuilder::new(table_column_count("strings")),
            types: VecBuilder::new(table_column_count("types")),
            protos: VecBuilder::new(table_column_count("protos")),
            proto_params: VecBuilder::new(table_column_count("proto_params")),
            fields: VecBuilder::new(table_column_count("fields")),
            methods: VecBuilder::new(table_column_count("methods")),
            classes: VecBuilder::new(table_column_count("classes")),
            class_interfaces: VecBuilder::new(table_column_count("class_interfaces")),
            class_fields: VecBuilder::new(table_column_count("class_fields")),
            class_methods: VecBuilder::new(table_column_count("class_methods")),
            code_items: VecBuilder::new(table_column_count("code_items")),
            try_items: VecBuilder::new(table_column_count("try_items")),
            catch_handlers: VecBuilder::new(table_column_count("catch_handlers")),
            debug_lines: VecBuilder::new(table_column_count("debug_line_entries")),
            debug_locals: VecBuilder::new(table_column_count("debug_locals")),
            arsc_packages: VecBuilder::new(table_column_count("arsc_packages")),
            arsc_types: VecBuilder::new(table_column_count("arsc_types")),
            arsc_resources: VecBuilder::new(table_column_count("arsc_resources")),
            manifest: VecBuilder::new(table_column_count("manifest")),
            manifest_permissions: VecBuilder::new(table_column_count("manifest_permissions")),
            manifest_components: VecBuilder::new(table_column_count("manifest_components")),
            manifest_filters: VecBuilder::new(table_column_count("manifest_filters")),
            manifest_filter_data: VecBuilder::new(table_column_count("manifest_filter_data")),
            manifest_metadata: VecBuilder::new(table_column_count("manifest_metadata")),
            manifest_query_intents: VecBuilder::new(table_column_count("manifest_query_intents")),
            method_strings: VecBuilder::new(table_column_count("method_strings")),
            method_calls: VecBuilder::new(table_column_count("method_calls")),
            method_field_accesses: VecBuilder::new(table_column_count("method_field_accesses")),
            method_used_types: VecBuilder::new(table_column_count("method_used_types")),
            method_refs: VecBuilder::new(table_column_count("method_refs")),
            method_numbers: VecBuilder::new(table_column_count("method_numbers")),
            method_opcodes: VecBuilder::new(table_column_count("method_opcodes")),
        }
    }

    /// Splice another chunk's builders into this one, preserving chunk order.
    fn merge_from(&mut self, other: DexBuilders) {
        self.dex_files.merge_from(other.dex_files);
        self.strings.merge_from(other.strings);
        self.types.merge_from(other.types);
        self.protos.merge_from(other.protos);
        self.proto_params.merge_from(other.proto_params);
        self.fields.merge_from(other.fields);
        self.methods.merge_from(other.methods);
        self.classes.merge_from(other.classes);
        self.class_interfaces.merge_from(other.class_interfaces);
        self.class_fields.merge_from(other.class_fields);
        self.class_methods.merge_from(other.class_methods);
        self.code_items.merge_from(other.code_items);
        self.try_items.merge_from(other.try_items);
        self.catch_handlers.merge_from(other.catch_handlers);
        self.debug_lines.merge_from(other.debug_lines);
        self.debug_locals.merge_from(other.debug_locals);
        self.arsc_packages.merge_from(other.arsc_packages);
        self.arsc_types.merge_from(other.arsc_types);
        self.arsc_resources.merge_from(other.arsc_resources);
        self.manifest.merge_from(other.manifest);
        self.manifest_permissions
            .merge_from(other.manifest_permissions);
        self.manifest_components
            .merge_from(other.manifest_components);
        self.manifest_filters.merge_from(other.manifest_filters);
        self.manifest_filter_data
            .merge_from(other.manifest_filter_data);
        self.manifest_metadata.merge_from(other.manifest_metadata);
        self.manifest_query_intents
            .merge_from(other.manifest_query_intents);
        self.method_strings.merge_from(other.method_strings);
        self.method_calls.merge_from(other.method_calls);
        self.method_field_accesses
            .merge_from(other.method_field_accesses);
        self.method_used_types.merge_from(other.method_used_types);
        self.method_refs.merge_from(other.method_refs);
        self.method_numbers.merge_from(other.method_numbers);
        self.method_opcodes.merge_from(other.method_opcodes);
    }

    fn register(self, connection: &Connection) -> Result<()> {
        let Self {
            dex_files,
            strings,
            types,
            protos,
            proto_params,
            fields,
            methods,
            classes,
            class_interfaces,
            class_fields,
            class_methods,
            code_items,
            try_items,
            catch_handlers,
            debug_lines,
            debug_locals,
            arsc_packages,
            arsc_types,
            arsc_resources,
            manifest,
            manifest_permissions,
            manifest_components,
            manifest_filters,
            manifest_filter_data,
            manifest_metadata,
            manifest_query_intents,
            method_strings,
            method_calls,
            method_field_accesses,
            method_used_types,
            method_refs,
            method_numbers,
            method_opcodes,
        } = self;
        let mut by_name: HashMap<&str, VecBuilder> = HashMap::new();
        by_name.insert("dex_files", dex_files);
        by_name.insert("strings", strings);
        by_name.insert("types", types);
        by_name.insert("protos", protos);
        by_name.insert("proto_params", proto_params);
        by_name.insert("fields", fields);
        by_name.insert("methods", methods);
        by_name.insert("classes", classes);
        by_name.insert("class_interfaces", class_interfaces);
        by_name.insert("class_fields", class_fields);
        by_name.insert("class_methods", class_methods);
        by_name.insert("code_items", code_items);
        by_name.insert("try_items", try_items);
        by_name.insert("catch_handlers", catch_handlers);
        by_name.insert("debug_line_entries", debug_lines);
        by_name.insert("debug_locals", debug_locals);
        by_name.insert("arsc_packages", arsc_packages);
        by_name.insert("arsc_types", arsc_types);
        by_name.insert("arsc_resources", arsc_resources);
        by_name.insert("manifest", manifest);
        by_name.insert("manifest_permissions", manifest_permissions);
        by_name.insert("manifest_components", manifest_components);
        by_name.insert("manifest_filters", manifest_filters);
        by_name.insert("manifest_filter_data", manifest_filter_data);
        by_name.insert("manifest_metadata", manifest_metadata);
        by_name.insert("manifest_query_intents", manifest_query_intents);
        by_name.insert("method_strings", method_strings);
        by_name.insert("method_calls", method_calls);
        by_name.insert("method_field_accesses", method_field_accesses);
        by_name.insert("method_used_types", method_used_types);
        by_name.insert("method_refs", method_refs);
        by_name.insert("method_numbers", method_numbers);
        by_name.insert("method_opcodes", method_opcodes);
        for spec in TABLES {
            let Some(builder) = by_name.remove(spec.name) else {
                return err(format!("DEX table {} has no builder", spec.name));
            };
            let columns = spec.columns.split(',').collect::<Vec<_>>();
            crate::shared::vtab::register_table(
                connection,
                spec.name,
                &columns,
                builder.finish()?,
            )?;
        }
        if let Some(stray) = by_name.into_keys().next() {
            return err(format!("DEX builder {stray} has no table"));
        }
        Ok(())
    }

    /// Finish every builder into registered data shape, in TABLES order —
    /// the lazy recipe's output.
    fn into_tables(self) -> Result<Vec<Arc<TableData>>> {
        let Self {
            dex_files,
            strings,
            types,
            protos,
            proto_params,
            fields,
            methods,
            classes,
            class_interfaces,
            class_fields,
            class_methods,
            code_items,
            try_items,
            catch_handlers,
            debug_lines,
            debug_locals,
            arsc_packages,
            arsc_types,
            arsc_resources,
            manifest,
            manifest_permissions,
            manifest_components,
            manifest_filters,
            manifest_filter_data,
            manifest_metadata,
            manifest_query_intents,
            method_strings,
            method_calls,
            method_field_accesses,
            method_used_types,
            method_refs,
            method_numbers,
            method_opcodes,
        } = self;
        let mut by_name: HashMap<&str, VecBuilder> = HashMap::new();
        by_name.insert("dex_files", dex_files);
        by_name.insert("strings", strings);
        by_name.insert("types", types);
        by_name.insert("protos", protos);
        by_name.insert("proto_params", proto_params);
        by_name.insert("fields", fields);
        by_name.insert("methods", methods);
        by_name.insert("classes", classes);
        by_name.insert("class_interfaces", class_interfaces);
        by_name.insert("class_fields", class_fields);
        by_name.insert("class_methods", class_methods);
        by_name.insert("code_items", code_items);
        by_name.insert("try_items", try_items);
        by_name.insert("catch_handlers", catch_handlers);
        by_name.insert("debug_line_entries", debug_lines);
        by_name.insert("debug_locals", debug_locals);
        by_name.insert("arsc_packages", arsc_packages);
        by_name.insert("arsc_types", arsc_types);
        by_name.insert("arsc_resources", arsc_resources);
        by_name.insert("manifest", manifest);
        by_name.insert("manifest_permissions", manifest_permissions);
        by_name.insert("manifest_components", manifest_components);
        by_name.insert("manifest_filters", manifest_filters);
        by_name.insert("manifest_filter_data", manifest_filter_data);
        by_name.insert("manifest_metadata", manifest_metadata);
        by_name.insert("manifest_query_intents", manifest_query_intents);
        by_name.insert("method_strings", method_strings);
        by_name.insert("method_calls", method_calls);
        by_name.insert("method_field_accesses", method_field_accesses);
        by_name.insert("method_used_types", method_used_types);
        by_name.insert("method_refs", method_refs);
        by_name.insert("method_numbers", method_numbers);
        by_name.insert("method_opcodes", method_opcodes);
        let mut output = Vec::with_capacity(TABLES.len());
        for spec in TABLES {
            let Some(builder) = by_name.remove(spec.name) else {
                return err(format!("DEX table {} has no builder", spec.name));
            };
            let columns = spec.columns.split(',').collect::<Vec<_>>();
            output.push(built_table(&columns, builder.finish()?)?);
        }
        if let Some(stray) = by_name.into_keys().next() {
            return err(format!("DEX builder {stray} has no table"));
        }
        Ok(output)
    }
}

struct Decl {
    access_flags: u32,
    kind: &'static str,
    opcode_count: u32,
    opcode_hex: String,
}

/// Descriptors composed into one buffer instead of one `String` per method
/// or field. A 148k-method app used to allocate ~450k intermediate strings
/// (params vector, join, format) for bytes the tables copy into their arena
/// anyway; the composed form is identical because [`Dex::write_method_descriptor`]
/// is the single source of the format.
struct DescriptorArena {
    buf: Vec<u8>,
    /// `starts[i]..starts[i + 1]` bounds descriptor `i`; the final element
    /// is the buffer length.
    starts: Vec<u32>,
}

impl DescriptorArena {
    fn new(hint: usize) -> Self {
        Self {
            buf: Vec::with_capacity(hint),
            starts: vec![0],
        }
    }

    fn get(&self, index: usize) -> &str {
        let start = usize::try_from(self.starts[index]).unwrap_or(0);
        let end = self
            .starts
            .get(index + 1)
            .map_or(start, |&end| usize::try_from(end).unwrap_or(start));
        // Composed from DEX string parts that are already UTF-8; the check
        // costs a few dozen bytes of scan per cell.
        std::str::from_utf8(&self.buf[start..end]).unwrap_or("")
    }
}

fn compose_method_descriptors(dex: &Dex) -> Result<DescriptorArena> {
    let mut arena = DescriptorArena::new(dex.methods.len() * 48);
    for index in 0..dex.methods.len() {
        dex.write_method_descriptor(index as u32, &mut arena.buf)?;
        arena.starts.push(
            u32::try_from(arena.buf.len())
                .map_err(|_| QuarryError("descriptor arena exceeds 4 GiB".into()))?,
        );
    }
    Ok(arena)
}

fn compose_field_descriptors(dex: &Dex) -> Result<DescriptorArena> {
    let mut arena = DescriptorArena::new(dex.fields.len() * 48);
    for index in 0..dex.fields.len() {
        dex.write_field_descriptor(index as u32, &mut arena.buf)?;
        arena.starts.push(
            u32::try_from(arena.buf.len())
                .map_err(|_| QuarryError("descriptor arena exceeds 4 GiB".into()))?,
        );
    }
    Ok(arena)
}

/// Per-file data shared by the index-driven and class-driven builders.
struct DexContext {
    types: Vec<String>,
    type_names: Vec<String>,
    method_descriptors: DescriptorArena,
    field_descriptors: DescriptorArena,
    method_names: Vec<String>,
    field_names: Vec<String>,
    declarations: HashMap<u32, Decl>,
}

fn dex_context(
    bytes: &[u8],
    dex: &Dex,
    options: &crate::dataset::LoadOptions,
) -> Result<DexContext> {
    let types = (0..dex.types.len() as u32)
        .map(|i| dex.type_descriptor(i).map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    let type_names = types.iter().map(|d| java_name(d)).collect::<Vec<_>>();
    let method_descriptors = compose_method_descriptors(dex)?;
    // Composing every field descriptor of a large app costs tens of
    // milliseconds; only the tables that read them pay for it.
    let want_fields = options.include_fields || options.include_class_fields;
    let (field_descriptors, field_names) = if want_fields {
        (
            compose_field_descriptors(dex)?,
            dex.fields
                .iter()
                .map(|f| dex.string(f.name_idx).map(str::to_owned))
                .collect::<Result<Vec<_>>>()?,
        )
    } else {
        (DescriptorArena::new(0), Vec::new())
    };
    let method_names = dex
        .methods
        .iter()
        .map(|m| dex.string(m.name_idx).map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    let mut declarations = HashMap::<u32, Decl>::new();
    if options.include_methods || options.include_method_opcodes {
        for class in &dex.classes {
            for method in &class.methods {
                let (opcode_count, opcode_hex) = if options.include_opcode_hex {
                    crate::android::dex::opcode_summary(bytes, method.code.as_ref())?
                } else {
                    // A width-only walk: the opcode-count columns need the
                    // count, not the instruction records.
                    let count = match method.code.as_ref() {
                        Some(code) => crate::android::dex::count_instructions(bytes, code)? as u32,
                        None => 0,
                    };
                    (count, String::new())
                };
                declarations.insert(
                    method.method_idx,
                    Decl {
                        access_flags: method.access_flags,
                        kind: method.kind,
                        opcode_count,
                        opcode_hex,
                    },
                );
            }
        }
    }
    Ok(DexContext {
        types,
        type_names,
        method_descriptors,
        field_descriptors,
        method_names,
        field_names,
        declarations,
    })
}

fn insert_dex<S: Sink>(
    builders: &mut DexBuilders<S>,
    file_id: u32,
    input: &DexInput,
    dex: &Dex,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let ctx = dex_context(&input.bytes, dex, options)?;
    insert_index_tables(builders, file_id, input, dex, &ctx, options)?;
    insert_classes(
        builders,
        file_id,
        &input.bytes,
        dex,
        &ctx,
        0,
        dex.classes.len(),
        options,
    )?;
    Ok(())
}

/// Index-driven tables, shared by the serial and class-parallel builders.
/// Each table is built only when the load options ask for it.
fn insert_index_tables<S: Sink>(
    builders: &mut DexBuilders<S>,
    file_id: u32,
    input: &DexInput,
    dex: &Dex,
    ctx: &DexContext,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    insert_dex_file(&mut builders.dex_files, file_id, input, dex)?;
    if options.include_strings {
        insert_strings(&mut builders.strings, file_id, dex)?;
    }
    if options.include_types {
        insert_types(
            &mut builders.types,
            file_id,
            dex,
            &ctx.types,
            &ctx.type_names,
        )?;
    }
    if options.include_protos || options.include_proto_params {
        insert_protos(
            &mut builders.protos,
            &mut builders.proto_params,
            file_id,
            dex,
            &ctx.types,
            options,
        )?;
    }
    if options.include_fields {
        insert_fields(
            &mut builders.fields,
            file_id,
            dex,
            &ctx.types,
            &ctx.field_names,
            &ctx.field_descriptors,
        )?;
    }
    if options.include_methods || options.include_method_opcodes {
        insert_methods(
            &mut builders.methods,
            &mut builders.method_opcodes,
            file_id,
            dex,
            &ctx.types,
            &ctx.method_names,
            &ctx.method_descriptors,
            &ctx.declarations,
            options,
        )?;
    }
    Ok(())
}

/// Build one file's tables with the class-driven work split across threads.
/// Index-driven tables stay serial; each worker fills its own builders for a
/// contiguous class range and the results splice-merge in range order.
fn build_file_parallel(
    builders: &mut DexBuilders,
    file_id: u32,
    input: &DexInput,
    dex: &Dex,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let ctx = dex_context(&input.bytes, dex, options)?;
    insert_index_tables(builders, file_id, input, dex, &ctx, options)?;
    let bytes: &[u8] = &input.bytes;

    let total = dex.classes.len();
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(4)
        .min(total / 1024 + 1);
    if threads <= 1 {
        insert_classes(builders, file_id, bytes, dex, &ctx, 0, total, options)?;
        return Ok(());
    }
    let range_size = total.div_ceil(threads);
    let ctx_ref = &ctx;
    let scoped: Result<()> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for start in (0..total).step_by(range_size) {
            let count = range_size.min(total - start);
            handles.push(scope.spawn(move || -> Result<DexBuilders> {
                let mut part = DexBuilders::new();
                insert_classes(
                    &mut part, file_id, bytes, dex, ctx_ref, start, count, options,
                )?;
                Ok(part)
            }));
        }
        for handle in handles {
            let part = handle
                .join()
                .map_err(|_| QuarryError("DEX class builder worker panicked".into()))??;
            builders.merge_from(part);
        }
        Ok(())
    });
    scoped
}

fn insert_dex_file<S: Sink>(s: &mut S, file_id: u32, input: &DexInput, dex: &Dex) -> Result<()> {
    u(s, 1, file_id)?;
    u(s, 2, file_id)?;
    text(s, 3, &input.source_path)?;
    text(s, 4, &input.entry_name)?;
    s.bind_i64(5, input.bytes.len() as i64)?;
    text(s, 6, &dex.header.dex_version)?;
    u(s, 7, dex.header.checksum)?;
    text(s, 8, &dex.header.signature_hex)?;
    u(s, 9, dex.header.file_size)?;
    u(s, 10, dex.header.header_size)?;
    u(s, 11, dex.header.endian_tag)?;
    row(s)
}

fn insert_strings<S: Sink>(s: &mut S, file_id: u32, dex: &Dex) -> Result<()> {
    for (index, value) in dex.strings.iter().enumerate() {
        u(s, 1, file_id)?;
        u(s, 2, index as u32)?;
        text(s, 3, value)?;
        row(s)?;
    }
    Ok(())
}

fn insert_types<S: Sink>(
    s: &mut S,
    file_id: u32,
    dex: &Dex,
    descriptors: &[String],
    names: &[String],
) -> Result<()> {
    for index in 0..dex.types.len() {
        u(s, 1, file_id)?;
        u(s, 2, index as u32)?;
        text(s, 3, &descriptors[index])?;
        text(s, 4, &names[index])?;
        row(s)?;
    }
    Ok(())
}

fn insert_protos<S: Sink>(
    p: &mut S,
    pp: &mut S,
    file_id: u32,
    dex: &Dex,
    types: &[String],
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    for (index, proto) in dex.protos.iter().enumerate() {
        if options.include_protos {
            let params = proto
                .parameters
                .iter()
                .map(|idx| types[*idx as usize].as_str())
                .collect::<Vec<_>>()
                .join(",");
            u(p, 1, file_id)?;
            u(p, 2, index as u32)?;
            text(p, 3, dex.string(proto.shorty_idx)?)?;
            u(p, 4, proto.return_type_idx)?;
            text(p, 5, &types[proto.return_type_idx as usize])?;
            u(p, 6, proto.parameters.len() as u32)?;
            text(p, 7, &params)?;
            row(p)?;
        }
        if options.include_proto_params {
            for (ordinal, type_idx) in proto.parameters.iter().enumerate() {
                u(pp, 1, file_id)?;
                u(pp, 2, index as u32)?;
                u(pp, 3, ordinal as u32)?;
                u(pp, 4, *type_idx)?;
                text(pp, 5, &types[*type_idx as usize])?;
                row(pp)?;
            }
        }
    }
    Ok(())
}

fn insert_fields<S: Sink>(
    s: &mut S,
    file_id: u32,
    dex: &Dex,
    types: &[String],
    names: &[String],
    descriptors: &DescriptorArena,
) -> Result<()> {
    for (index, field) in dex.fields.iter().enumerate() {
        u(s, 1, file_id)?;
        u(s, 2, index as u32)?;
        u(s, 3, field.class_idx as u32)?;
        text(s, 4, &types[field.class_idx as usize])?;
        u(s, 5, field.type_idx as u32)?;
        text(s, 6, &types[field.type_idx as usize])?;
        text(s, 7, &names[index])?;
        text(s, 8, descriptors.get(index))?;
        row(s)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_methods<S: Sink>(
    s: &mut S,
    o: &mut S,
    file_id: u32,
    dex: &Dex,
    types: &[String],
    names: &[String],
    descriptors: &DescriptorArena,
    declarations: &HashMap<u32, Decl>,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    // One scratch buffer for every method's parameter list: the join-per-
    // method allocation shows up in the profile of large inputs.
    let mut params = String::new();
    for (index, method) in dex.methods.iter().enumerate() {
        if options.include_methods {
            let proto = &dex.protos[method.proto_idx as usize];
            params.clear();
            for (position, idx) in proto.parameters.iter().enumerate() {
                if position > 0 {
                    params.push(',');
                }
                params.push_str(types[*idx as usize].as_str());
            }
            let declaration = declarations.get(&(index as u32));
            u(s, 1, file_id)?;
            u(s, 2, index as u32)?;
            u(s, 3, method.class_idx as u32)?;
            text(s, 4, &types[method.class_idx as usize])?;
            u(s, 5, method.proto_idx as u32)?;
            text(s, 6, &names[index])?;
            text(s, 7, descriptors.get(index))?;
            text(s, 8, &types[proto.return_type_idx as usize])?;
            u(s, 9, proto.parameters.len() as u32)?;
            text(s, 10, &params)?;
            if let Some(decl) = declaration {
                u(s, 11, decl.access_flags)?;
                u(s, 12, decl.opcode_count)?;
                text(s, 13, &decl.opcode_hex)?;
                text(s, 14, decl.kind)?;
            } else {
                for column in 11..=14 {
                    s.bind_null(column)?;
                }
            }
            row(s)?;
        }

        if options.include_method_opcodes {
            let declaration = declarations.get(&(index as u32));
            u(o, 1, file_id)?;
            u(o, 2, index as u32)?;
            if let Some(decl) = declaration {
                u(o, 3, decl.opcode_count)?;
                text(o, 4, &decl.opcode_hex)?;
            } else {
                o.bind_null(3)?;
                o.bind_null(4)?;
            }
            row(o)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_classes<S: Sink>(
    b: &mut DexBuilders<S>,
    file_id: u32,
    bytes: &[u8],
    dex: &Dex,
    ctx: &DexContext,
    class_start: usize,
    class_count: usize,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let DexBuilders {
        classes: c,
        class_interfaces: ci,
        class_fields: cf,
        class_methods: cm,
        code_items: code,
        try_items: ti,
        catch_handlers: ch,
        debug_lines: dl,
        debug_locals: dloc,
        method_strings: ms,
        method_calls: mc,
        method_field_accesses: mf,
        method_used_types: mt,
        method_refs: mr,
        method_numbers: mn,
        ..
    } = b;

    for (offset, class) in dex.classes[class_start..class_start + class_count]
        .iter()
        .enumerate()
    {
        let class_def_idx = class_start + offset;
        let class_descriptor = &ctx.types[class.class_idx as usize];
        if options.include_classes {
            u(c, 1, file_id)?;
            u(c, 2, class_def_idx as u32)?;
            u(c, 3, class.class_idx)?;
            text(c, 4, class_descriptor)?;
            u(c, 5, class.access_flags)?;
            optional_text(
                c,
                6,
                (class.superclass_idx != NO_INDEX)
                    .then(|| ctx.types[class.superclass_idx as usize].as_str()),
            )?;
            u(c, 7, class.interfaces.len() as u32)?;
            let source_file = if class.source_file_idx == NO_INDEX {
                None
            } else {
                Some(dex.string(class.source_file_idx)?)
            };
            optional_text(c, 8, source_file)?;
            row(c)?;
        }
        if options.include_class_interfaces {
            for (ordinal, interface) in class.interfaces.iter().enumerate() {
                u(ci, 1, file_id)?;
                u(ci, 2, class.class_idx)?;
                u(ci, 3, ordinal as u32)?;
                u(ci, 4, *interface)?;
                text(ci, 5, &ctx.types[*interface as usize])?;
                row(ci)?;
            }
        }
        if options.include_class_fields {
            for field in &class.fields {
                let index = field.field_idx as usize;
                u(cf, 1, file_id)?;
                u(cf, 2, class.class_idx)?;
                text(cf, 3, class_descriptor)?;
                u(cf, 4, field.field_idx)?;
                text(cf, 5, &ctx.field_names[index])?;
                text(cf, 6, ctx.field_descriptors.get(index))?;
                text(cf, 7, field.kind)?;
                u(cf, 8, field.access_flags)?;
                row(cf)?;
            }
        }
        for method in &class.methods {
            let index = method.method_idx as usize;
            if options.include_class_methods {
                u(cm, 1, file_id)?;
                u(cm, 2, class.class_idx)?;
                text(cm, 3, class_descriptor)?;
                u(cm, 4, method.method_idx)?;
                text(cm, 5, &ctx.method_names[index])?;
                text(cm, 6, ctx.method_descriptors.get(index))?;
                text(cm, 7, method.kind)?;
                u(cm, 8, method.access_flags)?;
                row(cm)?;
            }
            if let Some(code_data) = &method.code {
                if options.include_code_items {
                    u(code, 1, file_id)?;
                    u(code, 2, method.method_idx)?;
                    u(code, 3, code_data.code_off)?;
                    u(code, 4, code_data.registers_size as u32)?;
                    u(code, 5, code_data.ins_size as u32)?;
                    u(code, 6, code_data.outs_size as u32)?;
                    u(code, 7, code_data.tries_size as u32)?;
                    u(code, 8, code_data.debug_info_off)?;
                    u(code, 9, code_data.insns_size)?;
                    u(code, 10, code_data.insns_off)?;
                    optional_u(code, 11, code_data.tries_off)?;
                    optional_u(code, 12, code_data.handlers_off)?;
                    row(code)?;
                }
                insert_instructions(
                    dex,
                    bytes,
                    class.class_idx,
                    method,
                    file_id,
                    class_descriptor,
                    ctx.method_descriptors.get(index),
                    &ctx.method_names[index],
                    &ctx.types,
                    &ctx.type_names,
                    &ctx.method_descriptors,
                    &ctx.method_names,
                    &ctx.field_descriptors,
                    &ctx.field_names,
                    &mut *ms,
                    &mut *mc,
                    &mut *mf,
                    &mut *mt,
                    &mut *mr,
                    &mut *mn,
                    options,
                )?;
                insert_try_catch(ti, ch, file_id, method.method_idx, code_data)?;
                if options.include_debug_lines || options.include_debug_locals {
                    insert_debug_info(
                        dl,
                        dloc,
                        file_id,
                        method.method_idx,
                        bytes,
                        code_data,
                        method.access_flags & 0x8 != 0,
                        class_descriptor,
                        (class.source_file_idx != NO_INDEX).then_some(class.source_file_idx),
                        ctx.method_descriptors.get(index),
                        dex,
                        &ctx.types,
                        options,
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// Decode one method's `debug_info_item` and emit `debug_line_entries` /
/// `debug_locals` rows. Gated by the load options; methods without debug info
/// contribute nothing.
#[allow(clippy::too_many_arguments)]
fn insert_debug_info<S: Sink>(
    dl: &mut S,
    dloc: &mut S,
    file_id: u32,
    method_idx: u32,
    bytes: &[u8],
    code: &Code,
    is_static: bool,
    class_descriptor: &str,
    source_file_idx: Option<u32>,
    method_descriptor: &str,
    dex: &Dex,
    types: &[String],
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    if code.debug_info_off == 0 {
        return Ok(());
    }
    let param_descriptors = method_param_descriptors(method_descriptor);
    let (lines, locals) = decode_debug_info(
        bytes,
        code,
        is_static,
        class_descriptor,
        &param_descriptors,
        source_file_idx,
    )?;
    if options.include_debug_lines {
        for entry in lines {
            let source_file = match entry.source_file_idx {
                Some(idx) => dex.string(idx)?.to_string(),
                None => String::new(),
            };
            u(dl, 1, file_id)?;
            u(dl, 2, method_idx)?;
            u(dl, 3, entry.address)?;
            u(dl, 4, entry.line)?;
            text(dl, 5, &source_file)?;
            row(dl)?;
        }
    }
    if options.include_debug_locals {
        for local in locals {
            let name = match local.kind {
                DebugLocalKind::This => "this".to_string(),
                _ => match local.name_idx {
                    Some(idx) => dex.string(idx)?.to_string(),
                    None => String::new(),
                },
            };
            let descriptor = match &local.descriptor {
                Some(d) => d.clone(),
                None => match local.type_idx {
                    Some(idx) => types.get(idx as usize).cloned().unwrap_or_default(),
                    None => String::new(),
                },
            };
            let signature = match local.sig_idx {
                Some(idx) => dex.string(idx)?.to_string(),
                None => String::new(),
            };
            let kind = match local.kind {
                DebugLocalKind::This => "this",
                DebugLocalKind::Parameter(_) => "parameter",
                DebugLocalKind::Local => "local",
            };
            u(dloc, 1, file_id)?;
            u(dloc, 2, method_idx)?;
            u(dloc, 3, local.register)?;
            text(dloc, 4, kind)?;
            text(dloc, 5, &name)?;
            text(dloc, 6, &descriptor)?;
            text(dloc, 7, &signature)?;
            u(dloc, 8, local.start_address)?;
            u(dloc, 9, local.end_address)?;
            row(dloc)?;
        }
    }
    Ok(())
}

/// Split a method descriptor into its parameter type descriptors. Handles both
/// the bare form `(IJLjava/lang/String;)V` and the full `LClass;->name(...)R`
/// form, yielding `["I", "J", "Ljava/lang/String;"]`.
fn method_param_descriptors(descriptor: &str) -> Vec<String> {
    let raw = descriptor.as_bytes();
    let mut out = Vec::new();
    let Some(open) = raw.iter().position(|b| *b == b'(') else {
        return out;
    };
    let mut i = open + 1;
    while i < raw.len() && raw[i] != b')' {
        let start = i;
        while i < raw.len() && raw[i] == b'[' {
            i += 1;
        }
        if i < raw.len() && raw[i] == b'L' {
            while i < raw.len() && raw[i] != b';' {
                i += 1;
            }
            i = (i + 1).min(raw.len());
        } else if i < raw.len() {
            i += 1;
        }
        out.push(descriptor[start..i].to_string());
    }
    out
}

/// try_items and catch_handlers rows for one method body. Built whenever
/// code is prepared; methods without code contribute nothing.
fn insert_try_catch<S: Sink>(
    ti: &mut S,
    ch: &mut S,
    file_id: u32,
    method_idx: u32,
    code: &Code,
) -> Result<()> {
    for (try_idx, item) in code.try_items.iter().enumerate() {
        u(ti, 1, file_id)?;
        u(ti, 2, method_idx)?;
        u(ti, 3, try_idx as u32)?;
        u(ti, 4, item.start_addr)?;
        u(ti, 5, item.insn_count)?;
        u(ti, 6, item.handler_off)?;
        row(ti)?;
    }
    for arm in &code.catch_arms {
        u(ch, 1, file_id)?;
        u(ch, 2, method_idx)?;
        u(ch, 3, arm.handler_idx)?;
        u(ch, 4, arm.handler_off)?;
        u(ch, 5, arm.ordinal)?;
        match arm.type_idx {
            Some(type_idx) => u(ch, 6, type_idx)?,
            None => ch.bind_null(6)?,
        }
        u(ch, 7, arm.addr)?;
        u(ch, 8, u32::from(arm.catch_all))?;
        row(ch)?;
    }
    Ok(())
}

/// manifest-table rows for one APK input's parsed AndroidManifest.xml.
/// Parse `resources.arsc` and emit the package / type / resource tables.
fn insert_arsc<S: Sink>(builders: &mut DexBuilders<S>, file_id: u32, bytes: &[u8]) -> Result<()> {
    let DexBuilders {
        arsc_packages,
        arsc_types,
        arsc_resources,
        ..
    } = builders;
    let arsc = Arsc::parse(bytes)?;
    for package in &arsc.packages {
        u(arsc_packages, 1, file_id)?;
        u(arsc_packages, 2, package.id as u32)?;
        text(arsc_packages, 3, &package.name)?;
        row(arsc_packages)?;
        for ty in &package.types {
            u(arsc_types, 1, file_id)?;
            u(arsc_types, 2, package.id as u32)?;
            u(arsc_types, 3, ty.id as u32)?;
            text(arsc_types, 4, &ty.name)?;
            u(arsc_types, 5, ty.entries.len() as u32)?;
            row(arsc_types)?;
            for entry in &ty.entries {
                u(arsc_resources, 1, file_id)?;
                u(arsc_resources, 2, entry.resource_id)?;
                u(arsc_resources, 3, package.id as u32)?;
                u(arsc_resources, 4, ty.id as u32)?;
                text(arsc_resources, 5, &ty.name)?;
                text(arsc_resources, 6, &entry.name)?;
                u(arsc_resources, 7, entry.value.data_type as u32)?;
                u(arsc_resources, 8, entry.value.data)?;
                text(arsc_resources, 9, &entry.value.rendered)?;
                row(arsc_resources)?;
            }
        }
    }
    Ok(())
}

fn insert_manifest<S: Sink>(
    builders: &mut DexBuilders<S>,
    file_id: u32,
    source_path: &str,
    doc: &crate::android::manifest::ManifestDoc,
) -> Result<()> {
    let DexBuilders {
        manifest,
        manifest_permissions,
        manifest_components,
        manifest_filters,
        manifest_filter_data,
        manifest_metadata,
        manifest_query_intents,
        ..
    } = builders;
    u(manifest, 1, file_id)?;
    text(manifest, 2, source_path)?;
    optional_text(manifest, 3, doc.package.as_deref())?;
    optional_u(manifest, 4, doc.version_code.map(|value| value as u32))?;
    optional_text(manifest, 5, doc.version_name.as_deref())?;
    optional_u(manifest, 6, doc.min_sdk.map(|value| value as u32))?;
    optional_u(manifest, 7, doc.target_sdk.map(|value| value as u32))?;
    optional_u(manifest, 8, doc.max_sdk.map(|value| value as u32))?;
    optional_u(manifest, 9, doc.debuggable.map(u32::from))?;
    row(manifest)?;
    for (ordinal, permission) in doc.permissions.iter().enumerate() {
        u(manifest_permissions, 1, file_id)?;
        u(manifest_permissions, 2, ordinal as u32)?;
        text(manifest_permissions, 3, &permission.name)?;
        optional_u(
            manifest_permissions,
            4,
            permission.max_sdk.map(|value| value as u32),
        )?;
        row(manifest_permissions)?;
    }
    for (ordinal, component) in doc.components.iter().enumerate() {
        u(manifest_components, 1, file_id)?;
        u(manifest_components, 2, ordinal as u32)?;
        text(manifest_components, 3, &component.kind)?;
        text(manifest_components, 4, &component.name)?;
        optional_u(manifest_components, 5, component.exported.map(u32::from))?;
        optional_text(manifest_components, 6, component.permission.as_deref())?;
        optional_text(manifest_components, 7, component.process.as_deref())?;
        optional_u(manifest_components, 8, component.enabled.map(u32::from))?;
        optional_text(manifest_components, 9, component.authorities.as_deref())?;
        u(manifest_components, 10, component.line)?;
        row(manifest_components)?;
        for (filter_ordinal, filter) in component.filters.iter().enumerate() {
            for (entry_ordinal, action) in filter.actions.iter().enumerate() {
                u(manifest_filters, 1, file_id)?;
                u(manifest_filters, 2, ordinal as u32)?;
                u(manifest_filters, 3, filter_ordinal as u32)?;
                u(manifest_filters, 4, entry_ordinal as u32)?;
                text(manifest_filters, 5, "action")?;
                text(manifest_filters, 6, action)?;
                row(manifest_filters)?;
            }
            for (entry_ordinal, category) in filter.categories.iter().enumerate() {
                u(manifest_filters, 1, file_id)?;
                u(manifest_filters, 2, ordinal as u32)?;
                u(manifest_filters, 3, filter_ordinal as u32)?;
                u(manifest_filters, 4, entry_ordinal as u32)?;
                text(manifest_filters, 5, "category")?;
                text(manifest_filters, 6, category)?;
                row(manifest_filters)?;
            }
            for (data_ordinal, data) in filter.datas.iter().enumerate() {
                u(manifest_filter_data, 1, file_id)?;
                u(manifest_filter_data, 2, ordinal as u32)?;
                u(manifest_filter_data, 3, filter_ordinal as u32)?;
                u(manifest_filter_data, 4, data_ordinal as u32)?;
                optional_text(manifest_filter_data, 5, data.scheme.as_deref())?;
                optional_text(manifest_filter_data, 6, data.host.as_deref())?;
                optional_text(manifest_filter_data, 7, data.port.as_deref())?;
                optional_text(manifest_filter_data, 8, data.path.as_deref())?;
                optional_text(manifest_filter_data, 9, data.path_pattern.as_deref())?;
                optional_text(manifest_filter_data, 10, data.path_prefix.as_deref())?;
                optional_text(manifest_filter_data, 11, data.mime_type.as_deref())?;
                row(manifest_filter_data)?;
            }
        }
    }
    for metadata in &doc.metadata {
        u(manifest_metadata, 1, file_id)?;
        text(manifest_metadata, 2, &metadata.owner_kind)?;
        optional_u(manifest_metadata, 3, metadata.owner_ordinal)?;
        text(manifest_metadata, 4, &metadata.name)?;
        optional_text(manifest_metadata, 5, metadata.value.as_deref())?;
        row(manifest_metadata)?;
    }
    for entry in &doc.query_intents {
        u(manifest_query_intents, 1, file_id)?;
        u(manifest_query_intents, 2, entry.intent_ordinal)?;
        u(manifest_query_intents, 3, entry.ordinal)?;
        text(manifest_query_intents, 4, &entry.kind)?;
        text(manifest_query_intents, 5, &entry.value)?;
        row(manifest_query_intents)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_instructions<S: Sink>(
    dex: &Dex,
    bytes: &[u8],
    class_idx: u32,
    method: &EncodedMethod,
    file_id: u32,
    class_descriptor: &str,
    method_descriptor: &str,
    method_name: &str,
    types: &[String],
    type_names: &[String],
    method_descriptors: &DescriptorArena,
    method_names: &[String],
    field_descriptors: &DescriptorArena,
    field_names: &[String],
    ms: &mut S,
    mc: &mut S,
    mf: &mut S,
    mt: &mut S,
    mr: &mut S,
    mn: &mut S,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let Some(code) = method.code.as_ref() else {
        return Ok(());
    };
    let decoded = crate::android::dex::decode_code(bytes, code)?;
    for instruction in &decoded.instructions {
        for reference in &instruction.references {
            if options.include_method_refs {
                u(mr, 1, file_id)?;
                u(mr, 2, class_idx)?;
                u(mr, 3, method.method_idx)?;
                text(mr, 4, reference.kind)?;
                u(mr, 5, reference.index)?;
                optional_text(mr, 6, reference.using_type)?;
                row(mr)?;
            }
            match reference.kind {
                "string" if options.include_method_strings => {
                    text(ms, 1, method_descriptor)?;
                    text(ms, 2, class_descriptor)?;
                    text(ms, 3, method_name)?;
                    text(ms, 4, dex.string(reference.index)?)?;
                    u(ms, 5, file_id)?;
                    u(
                        ms,
                        6,
                        dex.methods[method.method_idx as usize].class_idx as u32,
                    )?;
                    u(ms, 7, method.method_idx)?;
                    u(ms, 8, reference.index)?;
                    row(ms)?;
                }
                "method" if options.include_method_calls => {
                    let callee = &dex.methods[reference.index as usize];
                    text(mc, 1, method_descriptor)?;
                    text(mc, 2, class_descriptor)?;
                    text(mc, 3, method_name)?;
                    text(mc, 4, method_descriptors.get(reference.index as usize))?;
                    text(mc, 5, &types[callee.class_idx as usize])?;
                    text(mc, 6, &method_names[reference.index as usize])?;
                    u(mc, 7, file_id)?;
                    u(
                        mc,
                        8,
                        dex.methods[method.method_idx as usize].class_idx as u32,
                    )?;
                    u(mc, 9, method.method_idx)?;
                    u(mc, 10, reference.index)?;
                    row(mc)?;
                }
                "field" if options.include_method_field_accesses => {
                    let field = &dex.fields[reference.index as usize];
                    text(mf, 1, method_descriptor)?;
                    text(mf, 2, class_descriptor)?;
                    text(mf, 3, method_name)?;
                    text(mf, 4, field_descriptors.get(reference.index as usize))?;
                    text(mf, 5, &types[field.class_idx as usize])?;
                    text(mf, 6, &field_names[reference.index as usize])?;
                    text(mf, 7, &types[field.type_idx as usize])?;
                    optional_text(mf, 8, reference.using_type)?;
                    u(mf, 9, file_id)?;
                    u(
                        mf,
                        10,
                        dex.methods[method.method_idx as usize].class_idx as u32,
                    )?;
                    u(mf, 11, method.method_idx)?;
                    u(mf, 12, reference.index)?;
                    row(mf)?;
                }
                "type" if options.include_method_used_types => {
                    text(mt, 1, method_descriptor)?;
                    text(mt, 2, class_descriptor)?;
                    text(mt, 3, method_name)?;
                    text(mt, 4, &types[reference.index as usize])?;
                    text(mt, 5, &type_names[reference.index as usize])?;
                    u(mt, 6, file_id)?;
                    u(
                        mt,
                        7,
                        dex.methods[method.method_idx as usize].class_idx as u32,
                    )?;
                    u(mt, 8, method.method_idx)?;
                    u(mt, 9, reference.index)?;
                    row(mt)?;
                }
                _ => {}
            }
        }
        if options.include_method_numbers {
            if let Some(number) = &instruction.number {
                u(mn, 1, file_id)?;
                u(
                    mn,
                    2,
                    dex.methods[method.method_idx as usize].class_idx as u32,
                )?;
                u(mn, 3, method.method_idx)?;
                u(mn, 4, instruction.opcode as u32)?;
                text(mn, 5, number.kind)?;
                mn.bind_i64(6, number.long_value)?;
                if let Some(value) = number.double_value {
                    mn.bind_f64(7, value)?;
                } else {
                    mn.bind_null(7)?;
                }
                row(mn)?;
            }
        }
    }
    Ok(())
}

fn java_name(descriptor: &str) -> String {
    match descriptor {
        "V" => "void".into(),
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "S" => "short".into(),
        "C" => "char".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        _ if descriptor.starts_with('L') && descriptor.ends_with(';') => {
            descriptor[1..descriptor.len() - 1].replace('/', ".")
        }
        _ if descriptor.starts_with('[') => {
            let count = descriptor.bytes().take_while(|b| *b == b'[').count();
            format!("{}{}", java_name(&descriptor[count..]), "[]".repeat(count))
        }
        _ => descriptor.replace('/', "."),
    }
}

#[cfg(test)]
mod tests {
    use super::{build_cache, method_param_descriptors, open_dataset};
    use crate::shared::sqlite::{Connection, Value};

    fn count_of(connection: &Connection, sql: &str) -> i64 {
        let result = connection.query_batch(sql, 0, 10).unwrap();
        match result
            .first()
            .and_then(|statement| statement.rows.first())
            .and_then(|row| row.first())
        {
            Some(Value::Int64(value)) => *value,
            other => panic!("unexpected count for {sql}: {other:?}"),
        }
    }

    #[test]
    fn streaming_cache_matches_vector_row_counts() {
        // The cache path streams rows into the file through prepared
        // statements; the interactive path accumulates column vectors. Both
        // backends share every insert function, so the two must produce
        // identical tables.
        let dir = std::env::temp_dir().join(format!("quarry-stream-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let inputs = vec![
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/debug_info.dex"),
        ];
        let options = crate::dataset::LoadOptions::full();
        build_cache(&inputs, &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let live = open_dataset(&inputs, options).unwrap();
        let mut debug_rows = 0;
        for table in [
            "methods",
            "classes",
            "method_calls",
            "debug_line_entries",
            "strings",
        ] {
            let sql = format!("select count(*) from {table}");
            assert_eq!(
                count_of(&cached, &sql),
                count_of(&live.connection, &sql),
                "{table} row counts differ"
            );
            if table == "debug_line_entries" {
                debug_rows = count_of(&cached, &sql);
            }
        }
        // The fixture exists to carry debug info; an empty table here would
        // make the comparison vacuous.
        assert!(debug_rows > 0, "fixture produced no debug_line_entries");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_method_param_descriptors() {
        // Full descriptors carry the `LClass;->name` prefix; the parameter
        // list starts at the first '('.
        assert_eq!(
            method_param_descriptors("LDebug;->add(II)I"),
            vec!["I".to_string(), "I".to_string()]
        );
        assert_eq!(
            method_param_descriptors("(IJLjava/lang/String;)V"),
            vec![
                "I".to_string(),
                "J".to_string(),
                "Ljava/lang/String;".to_string()
            ]
        );
        assert_eq!(method_param_descriptors("()V"), Vec::<String>::new());
        assert_eq!(
            method_param_descriptors("([Ljava/lang/Object;I)Ljava/util/List;"),
            vec!["[Ljava/lang/Object;".to_string(), "I".to_string()]
        );
    }
}
