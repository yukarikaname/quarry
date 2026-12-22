mod android;
mod dataset;
mod dotnet;
mod elf;
mod error;
mod jvm;
mod macho;
mod mcp;
mod python;
mod shared;
mod spirv;
mod unified;
mod wasm;

use crate::shared::database::Database;
use crate::shared::output::Format;
use crate::{
    android::TABLES, dotnet::DOTNET_TABLES, elf::ELF_TABLES, jvm::JVM_TABLES, macho::MACHO_TABLES,
    python::PYTHON_TABLES, spirv::SPIRV_TABLES, wasm::WASM_TABLES,
};
use error::{QuarryError, Result, err};

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    if let Err(error) = run() {
        eprintln!("quarry: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() {
        print_help();
        return Ok(());
    }
    let command = args.remove(0);
    match command.as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "-V" | "--version" | "version" => {
            println!(
                "quarry {VERSION} (SQLite {})",
                crate::shared::sqlite::Connection::version()
            );
            Ok(())
        }
        "query" | "query-cache" => command_query(&args),
        "prepare-cache" => command_prepare_cache(&args),
        "decode" => command_decode(&args),
        "shell" | "repl" => command_shell(&args),
        "tables" => command_tables(&args),
        "describe" | "desc" => command_describe(&args),
        "schema" => command_schema(&args),
        "import" => command_import(&args),
        "doctor" => command_doctor(&args),
        "mcp" => {
            if !args.is_empty() {
                return err("mcp takes no arguments");
            }
            mcp::serve()
        }
        other => err(format!("unknown command '{other}'; run quarry --help")),
    }
}

fn print_help() {
    println!(
        r#"quarry {VERSION} — SQL for files, memory and structured data

USAGE:
  quarry query [--database FILE] [--readonly] [--format table|json|jsonl|csv]
               [--limit N] [--offset N] [--output FILE] [--cache NAME=SELECT]...
               (--sql SQL | --file SQL_FILE | --interactive)...
  quarry shell [--database FILE] [--readonly]
  quarry prepare-cache --input FILE --output CACHE.sqlite
  quarry query-cache --cache-file CACHE.sqlite --sql SQL [--format table|json|csv]
  quarry decode --input FILE --method NAME [--file-id N]
  quarry tables [--database FILE]
  quarry describe TABLE [--database FILE] [--format table|json|csv]
  quarry schema [TABLE] [--database FILE]
  quarry import csv FILE --table NAME [--database FILE] [--delimiter ,] [--no-header]
  quarry doctor
  quarry mcp
  quarry --version

With no --database, queries use a private in-memory SQLite database.
The SQLite engine is linked from the host; no network or JVM is required.
Formats: DEX/APK (Android), JVM class/jar, WebAssembly, SPIR-V, CPython
.pyc, .NET assemblies, ELF and Mach-O (metadata only; decode says so).
"#
    );
}

fn value(args: &[String], index: &mut usize, option: &str) -> Result<String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| QuarryError(format!("{option} requires a value")))
}

fn database_arg(args: &[String], index: &mut usize) -> Result<PathBuf> {
    Ok(PathBuf::from(value(args, index, "--database")?))
}

fn open_database(path: Option<&Path>, readonly: bool) -> Result<Database> {
    Database::open(path, readonly)
}

fn command_query(args: &[String]) -> Result<()> {
    if args
        .iter()
        .any(|arg| arg == "--interactive" || arg == "--repl")
    {
        let shell_args = args
            .iter()
            .filter(|arg| *arg != "--interactive" && *arg != "--repl")
            .cloned()
            .collect::<Vec<_>>();
        return command_shell(&shell_args);
    }
    let mut database = None;
    let mut readonly = false;
    let mut format = Format::Table;
    let mut limit = 200usize;
    let mut offset = 0usize;
    let mut output = None;
    let mut scripts = Vec::new();
    let mut caches = Vec::new();
    let mut inputs = Vec::new();
    let mut cache_file = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--database" | "-d" => database = Some(database_arg(args, &mut i)?),
            "--readonly" | "--read-only" => readonly = true,
            "--format" | "-f" => {
                let text = value(args, &mut i, "--format")?;
                format = Format::parse(&text)
                    .ok_or_else(|| QuarryError(format!("unknown output format '{text}'")))?;
            }
            "--limit" => limit = parse_usize(&value(args, &mut i, "--limit")?, "--limit")?,
            "--offset" => offset = parse_usize(&value(args, &mut i, "--offset")?, "--offset")?,
            "--output" | "-o" => output = Some(PathBuf::from(value(args, &mut i, "--output")?)),
            "--sql" | "-s" => scripts.push(value(args, &mut i, "--sql")?),
            "--file" => scripts.push(std::fs::read_to_string(value(args, &mut i, "--file")?)?),
            "--cache" => caches.push(value(args, &mut i, "--cache")?),
            "--input" | "-i" => inputs.push(PathBuf::from(value(args, &mut i, "--input")?)),
            "--cache-file" => {
                cache_file = Some(PathBuf::from(value(args, &mut i, "--cache-file")?))
            }
            other => return err(format!("unknown query option '{other}'")),
        }
        i += 1;
    }
    if scripts.is_empty() {
        return err("query requires at least one --sql or --file");
    }
    let db = if let Some(cache) = cache_file {
        if database.is_some() || !inputs.is_empty() {
            return err("--cache-file cannot be combined with --database or --input");
        }
        open_database(Some(&cache), true)?
    } else if inputs.is_empty() {
        open_database(database.as_deref(), readonly)?
    } else {
        if database.is_some() {
            return err("--input and --database cannot be used together");
        }
        let options = query_load_options(&scripts, &caches);
        crate::dataset::open_one_shot(&inputs, options)?
    };
    for definition in caches {
        create_cache(&db, &definition)?;
    }
    let mut statements = Vec::new();
    for script in scripts {
        statements.extend(db.query(&script, offset, limit)?);
    }
    write_output(
        output.as_deref(),
        &crate::shared::output::render(&db.name(), &statements, format),
    )
}

fn command_prepare_cache(args: &[String]) -> Result<()> {
    let mut inputs = Vec::new();
    let mut output = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" => inputs.push(PathBuf::from(value(args, &mut i, "--input")?)),
            "--output" | "-o" => output = Some(PathBuf::from(value(args, &mut i, "--output")?)),
            other => return err(format!("unknown prepare-cache option '{other}'")),
        }
        i += 1;
    }
    if inputs.is_empty() {
        return err("prepare-cache requires at least one --input");
    }
    let output = output.ok_or_else(|| QuarryError("prepare-cache requires --output".into()))?;
    // The cache file is the artifact; retaining the parsed source
    // structures alongside it is pure overhead — gigabytes of it on large
    // DEX inputs.
    let mut options = crate::dataset::LoadOptions::full();
    options.retain_code = false;
    crate::dataset::build_cache(&inputs, &output, options)?;
    println!("wrote {}", output.display());
    Ok(())
}

fn command_decode(args: &[String]) -> Result<()> {
    let mut input = None;
    let mut method = None;
    let mut file_id = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" => input = Some(PathBuf::from(value(args, &mut i, "--input")?)),
            "--method" | "-m" => method = Some(value(args, &mut i, "--method")?),
            "--file-id" => file_id = parse_usize(&value(args, &mut i, "--file-id")?, "--file-id")?,
            other => return err(format!("unknown decode option '{other}'")),
        }
        i += 1;
    }
    let input = input.ok_or_else(|| QuarryError("decode requires --input".into()))?;
    let method = method.ok_or_else(|| QuarryError("decode requires --method".into()))?;
    // Decoding only needs the parsed artifact. SPIR-V and WASM decoders work
    // directly on the module, so parse them instead of building a full
    // SQLite dataset.
    let format = crate::dataset::detect(std::slice::from_ref(&input))?;
    if format == crate::dataset::Format::Spirv {
        if file_id != 0 {
            return err(format!("SPIR-V file_id {file_id} is out of range"));
        }
        let bytes = std::fs::read(&input)?;
        let module = crate::spirv::parser::SpirvModule::parse(&bytes)?;
        let function_id = crate::spirv::dis::find_function(&module, &method)?;
        print!(
            "{}",
            crate::spirv::dis::decode_function(&module, function_id)?
        );
        return Ok(());
    }
    if format == crate::dataset::Format::Wasm {
        if file_id != 0 {
            return err(format!("WASM file_id {file_id} is out of range"));
        }
        let bytes = std::fs::read(&input)?;
        let module = crate::wasm::parser::WasmModule::parse(&bytes)
            .map_err(|e| QuarryError(format!("{}: {e}", input.display())))?;
        let function_idx = crate::wasm::wat::find_function(&module, &method)?;
        print!(
            "{}",
            crate::wasm::wat::decode_function(&module, function_idx)?
        );
        return Ok(());
    }
    if format == crate::dataset::Format::Elf {
        return err(
            "decode is not supported for ELF inputs: Quarry exposes ELF metadata only (no disassembly); query elf_symbols, elf_sections, elf_relocations or elf_dynamic instead",
        );
    }
    if format == crate::dataset::Format::Macho {
        return err(
            "decode is not supported for Mach-O inputs: Quarry exposes Mach-O metadata only (no disassembly); query macho_symbols, macho_sections or macho_segments instead",
        );
    }
    if format == crate::dataset::Format::Dotnet {
        if file_id != 0 {
            return err(format!(".NET file_id {file_id} is out of range"));
        }
        let bytes = std::fs::read(&input)?;
        let assembly = crate::dotnet::parser::DotnetAssembly::parse(&bytes)
            .map_err(|e| QuarryError(format!("{}: {e}", input.display())))?;
        let row = crate::dotnet::find_method(&assembly, &method)?;
        let body = assembly.method_body(&bytes, row)?;
        let mut output = format!(".maxstack {}\n", body.max_stack);
        crate::dotnet::cil::decode_method(&assembly, &body, &mut output)?;
        print!("{output}");
        return Ok(());
    }
    let db = crate::dataset::open_dataset_with_options(
        &[input],
        crate::dataset::LoadOptions {
            // decode works from retained code, never from these tables.
            include_opcode_hex: false,
            include_constant_pool: false,
            include_classes: false,
            include_strings: false,
            include_types: false,
            include_protos: false,
            include_proto_params: false,
            include_fields: false,
            include_methods: false,
            include_method_opcodes: false,
            include_class_interfaces: false,
            include_class_fields: false,
            include_class_methods: false,
            include_code_items: false,
            include_debug_lines: false,
            include_debug_locals: false,
            include_arsc: false,
            include_manifest: false,
            include_method_refs: false,
            include_method_numbers: false,
            include_method_calls: false,
            include_method_strings: false,
            include_method_field_accesses: false,
            include_method_used_types: false,
            include_raw_operands: false,
            prepare_code: true,
            retain_code: true,
            // decode works from the retained parse structures, never from
            // tables or views.
            include_views: false,
            referenced_tables: None,
        },
    )?;
    if let Some(files) = db.python.as_ref() {
        let file = files
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("Python file_id {file_id} is out of range")))?;
        let code = crate::python::dis::find_code(&file.code, &method)
            .ok_or_else(|| QuarryError(format!("Python code object not found: {method}")))?;
        print!("{}", crate::python::dis::decode_code(code)?);
        return Ok(());
    }
    if let Some(modules) = db.spirv.as_ref() {
        let module = modules
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("SPIR-V file_id {file_id} is out of range")))?;
        let function_id = crate::spirv::dis::find_function(module, &method)?;
        print!(
            "{}",
            crate::spirv::dis::decode_function(module, function_id)?
        );
        return Ok(());
    }
    if let Some(modules) = db.wasm.as_ref() {
        let module = modules
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("WASM file_id {file_id} is out of range")))?;
        let function_idx = crate::wasm::wat::find_function(module, &method)?;
        print!(
            "{}",
            crate::wasm::wat::decode_function(module, function_idx)?
        );
        return Ok(());
    }
    if let Some(classes) = db.jvm.as_ref().filter(|classes| !classes.is_empty()) {
        let class = classes
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("JVM file_id {file_id} is out of range")))?;
        let method_idx = crate::jvm::javap::find_method(class, &method)?;
        print!("{}", crate::jvm::javap::decode_method(class, method_idx)?);
        return Ok(());
    }
    if let Some(inputs) = db.jvm_source.as_ref() {
        let input = inputs
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("JVM file_id {file_id} is out of range")))?;
        let class = crate::jvm::parser::ClassFile::parse(&input.bytes)
            .map_err(|e| QuarryError(format!("{}!{}: {e}", input.source_path, input.entry_name)))?;
        let method_idx = crate::jvm::javap::find_method(&class, &method)?;
        print!("{}", crate::jvm::javap::decode_method(&class, method_idx)?);
        return Ok(());
    }
    let reparsed_dex;
    let dex = if let Some(files) = db.android.as_ref().filter(|files| !files.is_empty()) {
        files
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("DEX file_id {file_id} is out of range")))?
    } else if let Some(inputs) = db.android_source.as_ref() {
        let input = inputs
            .get(file_id)
            .ok_or_else(|| QuarryError(format!("DEX file_id {file_id} is out of range")))?;
        reparsed_dex = crate::android::dex::Dex::parse(&input.bytes)
            .map_err(|e| QuarryError(format!("{}!{}: {e}", input.source_path, input.entry_name)))?;
        &reparsed_dex
    } else {
        return err("decode input is not Android or JVM data");
    };
    let dex_bytes = db
        .android_source
        .as_ref()
        .and_then(|inputs| inputs.get(file_id))
        .map(|input| input.bytes.as_slice())
        .ok_or_else(|| QuarryError(format!("DEX file_id {file_id} is out of range")))?;
    let method_idx = crate::android::smali::find_method(dex, &method)?;
    print!(
        "{}",
        crate::android::smali::decode_method(dex_bytes, dex, method_idx)?
    );
    Ok(())
}

fn query_load_options(scripts: &[String], caches: &[String]) -> crate::dataset::LoadOptions {
    // Scan the SQL and any --cache view bodies: a table is built when the
    // query names it (or asks for every column); unified views expand to
    // their DEX base tables. Unnamed tables still register, empty.
    let lower = [scripts, caches].concat().join("\n").to_ascii_lowercase();
    let select_star = lower.contains("select *");
    let on = |name: &str| select_star || lower.contains(name);
    let units = on("v_units");
    let members = on("v_members");
    let calls_view = on("v_calls");
    let include_opcode_hex = lower.contains("opcode_");
    let include_method_calls = lower.contains("method_calls") || calls_view;
    let include_method_strings = lower.contains("method_strings");
    let include_method_field_accesses = lower.contains("method_field_accesses") || calls_view;
    let include_method_used_types = lower.contains("method_used_types");
    let include_method_refs = lower.contains("method_refs");
    let include_method_numbers = lower.contains("method_numbers");
    let include_method_opcodes = lower.contains("method_opcodes");
    let include_classes = lower.contains("classes") || units;
    let include_strings = lower.contains("strings");
    let include_types = lower.contains("types");
    let include_protos = lower.contains("protos");
    let include_proto_params = lower.contains("proto_params");
    let include_fields = lower.contains("fields") || members;
    let include_methods = lower.contains("methods") || members;
    let include_class_interfaces = lower.contains("class_interfaces");
    let include_class_fields = lower.contains("class_fields");
    let include_class_methods = lower.contains("class_methods");
    let include_code_items = lower.contains("code_items");
    let include_debug_lines = lower.contains("debug_line_entries");
    let include_debug_locals = lower.contains("debug_locals");
    let include_arsc = lower.contains("arsc_");
    // Code parsing happens when any code-driven table might be built.
    let prepare_code = include_opcode_hex
        || include_method_calls
        || include_method_strings
        || include_method_field_accesses
        || include_method_used_types
        || include_method_refs
        || include_method_numbers
        || include_method_opcodes
        || include_code_items
        || include_debug_lines
        || include_debug_locals
        || lower.contains("try_items")
        || lower.contains("catch_handlers");
    // Selective loading for ELF/Mach-O: collect every table name the SQL
    // (or a --cache view body) references. Unified views expand to their
    // base tables across formats; over-inclusion is harmless because each
    // format only checks its own names.
    let mut referenced: std::collections::HashSet<String> = std::collections::HashSet::new();
    for table in TABLES
        .iter()
        .chain(JVM_TABLES.iter())
        .chain(WASM_TABLES.iter())
        .chain(SPIRV_TABLES.iter())
        .chain(PYTHON_TABLES.iter())
        .chain(DOTNET_TABLES.iter())
        .chain(ELF_TABLES.iter())
        .chain(MACHO_TABLES.iter())
    {
        if select_star || lower.contains(table.name) {
            referenced.insert(table.name.to_string());
        }
    }
    if units {
        referenced.extend(
            [
                "classes",
                "jvm_classes",
                "spirv_entry_points",
                "python_code_objects",
                "dotnet_types",
            ]
            .into_iter()
            .map(String::from),
        );
    }
    if members {
        referenced.extend(
            [
                "methods",
                "fields",
                "jvm_methods",
                "jvm_fields",
                "wasm_functions",
                "spirv_functions",
                "python_code_objects",
                "dotnet_methods",
                "dotnet_fields",
                "elf_symbols",
                "macho_symbols",
            ]
            .into_iter()
            .map(String::from),
        );
    }
    if calls_view {
        referenced.extend(
            [
                "method_calls",
                "method_field_accesses",
                "jvm_method_calls",
                "wasm_method_calls",
                "spirv_function_calls",
                "python_method_calls",
                "dotnet_method_calls",
            ]
            .into_iter()
            .map(String::from),
        );
    }
    crate::dataset::LoadOptions {
        include_opcode_hex,
        include_constant_pool: lower.contains("jvm_constant_pool"),
        include_classes,
        include_strings,
        include_types,
        include_protos,
        include_proto_params,
        include_fields,
        include_methods,
        include_method_opcodes,
        include_class_interfaces,
        include_class_fields,
        include_class_methods,
        include_code_items,
        include_debug_lines,
        include_debug_locals,
        include_arsc,
        include_manifest: lower.contains("manifest"),
        include_method_refs,
        include_method_numbers,
        include_method_calls,
        include_method_strings,
        include_method_field_accesses,
        include_method_used_types,
        include_raw_operands: lower.contains("operands_hex"),
        prepare_code,
        retain_code: false,
        include_views: units || members || calls_view,
        referenced_tables: Some(referenced),
    }
}

fn create_cache(db: &Database, definition: &str) -> Result<()> {
    let (name, sql) = definition
        .split_once('=')
        .ok_or_else(|| QuarryError("--cache expects NAME=SELECT ...".into()))?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return err("cache name must contain only ASCII letters, digits and underscore");
    }
    let body = sql.trim_start();
    let lower = body.to_ascii_lowercase();
    if !(lower.starts_with("select ") || lower.starts_with("with ")) {
        return err("cache body must be a SELECT or WITH query");
    }
    db.connection.execute(&format!(
        "CREATE TEMP VIEW {} AS {body}",
        crate::shared::csv::quote_identifier(name)
    ))
}

fn command_tables(args: &[String]) -> Result<()> {
    let (database, readonly) = only_database(args)?;
    let db = open_database(database.as_deref(), readonly)?;
    for table in db.tables()? {
        println!("{table}");
    }
    Ok(())
}

fn command_describe(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return err("describe requires TABLE");
    }
    let table = &args[0];
    let (database, readonly, format) = database_and_format(&args[1..])?;
    let db = open_database(database.as_deref(), readonly)?;
    let statement = db.describe(table)?;
    print!(
        "{}",
        crate::shared::output::render(&db.name(), &[statement], format)
    );
    Ok(())
}

fn command_schema(args: &[String]) -> Result<()> {
    let table = args.first().filter(|arg| !arg.starts_with('-')).cloned();
    let skip = usize::from(table.is_some());
    let (database, readonly) = only_database(&args[skip..])?;
    let db = open_database(database.as_deref(), readonly)?;
    for sql in db.schema_sql(table.as_deref())? {
        println!("{sql};");
    }
    Ok(())
}

fn command_import(args: &[String]) -> Result<()> {
    if args.first().map(String::as_str) != Some("csv") {
        return err("currently supported import format: csv");
    }
    if args.len() < 2 {
        return err("import csv requires FILE");
    }
    let file = PathBuf::from(&args[1]);
    let mut table = None;
    let mut database = None;
    let mut delimiter = ',';
    let mut header = true;
    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--table" | "-t" => table = Some(value(args, &mut i, "--table")?),
            "--database" | "-d" => database = Some(database_arg(args, &mut i)?),
            "--delimiter" => {
                let text = value(args, &mut i, "--delimiter")?;
                let mut chars = text.chars();
                delimiter = chars
                    .next()
                    .ok_or_else(|| QuarryError("delimiter cannot be empty".into()))?;
                if chars.next().is_some() {
                    return err("delimiter must be one character");
                }
            }
            "--no-header" => header = false,
            "--header" => header = true,
            other => return err(format!("unknown import option '{other}'")),
        }
        i += 1;
    }
    let table = table.ok_or_else(|| QuarryError("import requires --table NAME".into()))?;
    let input = std::fs::read_to_string(file)?;
    let db = open_database(database.as_deref(), false)?;
    let report = crate::shared::csv::import(&db.connection, &table, &input, delimiter, header)?;
    println!("imported {} row(s) into {}", report.rows, report.table);
    for (name, kind) in report.columns {
        println!("  {name}: {}", kind.sql());
    }
    Ok(())
}

fn command_doctor(args: &[String]) -> Result<()> {
    if !args.is_empty() {
        return err("doctor takes no arguments");
    }
    let db = Database::open(None, false)?;
    println!("quarry: {VERSION}");
    println!("SQLite: {}", crate::shared::sqlite::Connection::version());
    for feature in ["json()", "fts5"] {
        let result = match feature {
            "json()" => db.query("select json_extract('{\"ok\":1}', '$.ok')", 0, 1),
            _ => db.query("create virtual table temp.__quarry_fts using fts5(content); drop table temp.__quarry_fts", 0, 1),
        };
        println!(
            "{feature}: {}",
            if result.is_ok() {
                "available"
            } else {
                "unavailable"
            }
        );
    }
    Ok(())
}

fn command_shell(args: &[String]) -> Result<()> {
    let (database, readonly) = only_database(args)?;
    let db = open_database(database.as_deref(), readonly)?;
    println!("quarry {VERSION} — {}. .help for commands", db.name());
    let stdin = std::io::stdin();
    let interactive = stdin.is_terminal();
    let mut format = Format::Table;
    let mut limit = 200usize;
    let mut buffer = String::new();
    loop {
        if interactive {
            if buffer.is_empty() {
                print!("quarry> ");
            } else {
                print!("   ...> ");
            }
            std::io::stdout().flush()?;
        }
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if buffer.is_empty() && trimmed.starts_with('.') {
            let mut parts = trimmed.split_whitespace();
            let command = parts.next().unwrap_or_default();
            let argument = parts.next();
            match command {
                ".quit" | ".exit" => break,
                ".help" => println!(
                    ".tables  .schema [TABLE]  .mode table|json|jsonl|csv  .limit N  .read FILE  .quit"
                ),
                ".tables" => {
                    for table in db.tables()? {
                        println!("{table}");
                    }
                }
                ".schema" => {
                    for sql in db.schema_sql(argument)? {
                        println!("{sql};");
                    }
                }
                ".mode" => {
                    let text =
                        argument.ok_or_else(|| QuarryError(".mode requires a format".into()))?;
                    format = Format::parse(text)
                        .ok_or_else(|| QuarryError(format!("unknown output format '{text}'")))?;
                }
                ".limit" => {
                    limit = parse_usize(
                        argument.ok_or_else(|| QuarryError(".limit requires N".into()))?,
                        ".limit",
                    )?
                }
                ".read" => {
                    let file = argument.ok_or_else(|| QuarryError(".read requires FILE".into()))?;
                    run_script(&db, &std::fs::read_to_string(file)?, 0, limit, format);
                }
                _ => eprintln!("quarry: unknown command {command}; use .help"),
            }
            continue;
        }
        if trimmed.is_empty() && buffer.is_empty() {
            continue;
        }
        buffer.push_str(&line);
        let submit = trimmed.is_empty() || trimmed.ends_with(';');
        if submit {
            run_script(&db, &buffer, 0, limit, format);
            buffer.clear();
        }
    }
    if !buffer.trim().is_empty() {
        run_script(&db, &buffer, 0, limit, format);
    }
    Ok(())
}

fn run_script(db: &Database, sql: &str, offset: usize, limit: usize, format: Format) {
    match db.query(sql, offset, limit) {
        Ok(statements) => print!(
            "{}",
            crate::shared::output::render(&db.name(), &statements, format)
        ),
        Err(error) => eprintln!("quarry: {error}"),
    }
}

fn only_database(args: &[String]) -> Result<(Option<PathBuf>, bool)> {
    let mut database = None;
    let mut readonly = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--database" | "-d" => database = Some(database_arg(args, &mut i)?),
            "--readonly" | "--read-only" => readonly = true,
            other => return err(format!("unknown option '{other}'")),
        }
        i += 1;
    }
    Ok((database, readonly))
}

fn database_and_format(args: &[String]) -> Result<(Option<PathBuf>, bool, Format)> {
    let mut format = Format::Table;
    let mut rest = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--format" || args[i] == "-f" {
            let text = value(args, &mut i, "--format")?;
            format = Format::parse(&text)
                .ok_or_else(|| QuarryError(format!("unknown output format '{text}'")))?;
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }
    let (database, readonly) = only_database(&rest)?;
    Ok((database, readonly, format))
}

fn parse_usize(text: &str, option: &str) -> Result<usize> {
    text.parse().map_err(|_| {
        QuarryError(format!(
            "{option} expects a non-negative integer, got '{text}'"
        ))
    })
}

fn write_output(path: Option<&Path>, content: &str) -> Result<()> {
    match path {
        Some(path) => std::fs::write(path, content).map_err(Into::into),
        None => {
            print!("{content}");
            std::io::stdout().flush().map_err(Into::into)
        }
    }
}
