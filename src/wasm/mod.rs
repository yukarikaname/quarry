//! WebAssembly relational schema and loader.

pub mod parser;
pub mod wat;

use crate::error::{QuarryError, Result, err};
use crate::shared::database::Database;
use crate::shared::sqlite::{Connection, inserter};
use crate::shared::table::TableSpec;
use crate::shared::vtab::{row, text, u};
use crate::wasm::parser::{Function, Instruction, WasmModule};
use std::path::{Path, PathBuf};

pub const WASM_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "wasm_files",
        columns: "file_id UInt32,source_path Utf8,entry_name Utf8,version UInt32,type_count UInt32,import_count UInt32,function_count UInt32,export_count UInt32",
    },
    TableSpec {
        name: "wasm_types",
        columns: "file_id UInt32,type_idx UInt32,params Utf8,results Utf8",
    },
    TableSpec {
        name: "wasm_imports",
        columns: "file_id UInt32,import_idx UInt32,module Utf8,name Utf8,kind UInt32,type_idx UInt32",
    },
    TableSpec {
        name: "wasm_functions",
        columns: "file_id UInt32,function_idx UInt32,imported UInt32,type_idx UInt32,export_name Utf8,code_size UInt32,local_count UInt32,opcode_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "wasm_exports",
        columns: "file_id UInt32,export_idx UInt32,name Utf8,kind UInt32,\"index\" UInt32",
    },
    TableSpec {
        name: "wasm_globals",
        columns: "file_id UInt32,global_idx UInt32,value_type UInt32,mutable UInt32,init_expr_hex Utf8",
    },
    TableSpec {
        name: "wasm_method_calls",
        columns: "file_id UInt32,function_idx UInt32,caller Utf8,callee_function_idx UInt32,callee Utf8,kind Utf8",
    },
    TableSpec {
        name: "wasm_method_refs",
        columns: "file_id UInt32,function_idx UInt32,index_kind Utf8,\"index\" UInt32",
    },
    TableSpec {
        name: "wasm_method_numbers",
        columns: "file_id UInt32,function_idx UInt32,opcode UInt32,number_type Utf8,long_value Int64,double_value Float64",
    },
    TableSpec {
        name: "wasm_method_opcodes",
        columns: "file_id UInt32,function_idx UInt32,opcode_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "wasm_code_items",
        columns: "file_id UInt32,function_idx UInt32,body_off UInt64,code_size UInt32,local_count UInt32",
    },
];

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    let started = std::time::Instant::now();
    let connection = Connection::memory()?;
    create_schema(&connection)?;
    let schema_done = started.elapsed();
    connection.configure_bulk_load()?;
    connection.execute("BEGIN IMMEDIATE")?;
    let mut parsed = Vec::new();
    let mut parse_time = std::time::Duration::ZERO;
    let mut insert_time = std::time::Duration::ZERO;
    let result = (|| {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let parse_started = std::time::Instant::now();
            let module = WasmModule::parse(&bytes)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            parse_time += parse_started.elapsed();
            let insert_started = std::time::Instant::now();
            insert_module(&connection, file_id as u32, path, &module, &options)?;
            insert_time += insert_started.elapsed();
            parsed.push(module);
        }
        connection.execute("COMMIT")?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = connection.execute("ROLLBACK");
        return Err(error);
    }
    let indexes_started = std::time::Instant::now();
    create_indexes(&connection, &options)?;
    if timing {
        eprintln!(
            "timing: schema={:.3}s parse={:.3}s insert={:.3}s indexes={:.3}s",
            schema_done.as_secs_f64(),
            parse_time.as_secs_f64(),
            insert_time.as_secs_f64(),
            indexes_started.elapsed().as_secs_f64(),
        );
    }
    Ok(Database {
        connection,
        path: None,
        android: None,
        jvm: None,
        android_source: None,
        jvm_source: None,
        wasm: Some(parsed),
        spirv: None,
        python: None,
        dotnet: None,
        dotnet_source: None,
    })
}

fn create_schema(connection: &Connection) -> Result<()> {
    for table in WASM_TABLES {
        let columns = table
            .columns
            .split(',')
            .map(|column| {
                let (name, data_type) = column.rsplit_once(' ').expect("WASM schema column");
                format!(
                    "{name} {}",
                    if data_type.starts_with("Utf8") {
                        "TEXT"
                    } else {
                        data_type
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        connection.execute(&format!("CREATE TABLE {} ({columns})", table.name))?;
    }
    Ok(())
}

fn insert_module(
    connection: &Connection,
    file_id: u32,
    path: &Path,
    module: &WasmModule,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let source = path.display().to_string();
    let entry = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut f = inserter(
        connection,
        "wasm_files",
        &[
            "file_id",
            "source_path",
            "entry_name",
            "version",
            "type_count",
            "import_count",
            "function_count",
            "export_count",
        ],
    )?;
    u(&mut f, 1, file_id)?;
    text(&mut f, 2, &source)?;
    text(&mut f, 3, &entry)?;
    u(&mut f, 4, 1)?;
    u(&mut f, 5, module.types.len() as u32)?;
    u(&mut f, 6, module.imports.len() as u32)?;
    u(&mut f, 7, module.functions.len() as u32)?;
    u(&mut f, 8, module.exports.len() as u32)?;
    row(&mut f)?;

    let mut t = inserter(
        connection,
        "wasm_types",
        &["file_id", "type_idx", "params", "results"],
    )?;
    for (index, ty) in module.types.iter().enumerate() {
        u(&mut t, 1, file_id)?;
        u(&mut t, 2, index as u32)?;
        text(
            &mut t,
            3,
            &ty.params
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
        )?;
        text(
            &mut t,
            4,
            &ty.results
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
        )?;
        row(&mut t)?;
    }

    let mut i = inserter(
        connection,
        "wasm_imports",
        &[
            "file_id",
            "import_idx",
            "module",
            "name",
            "kind",
            "type_idx",
        ],
    )?;
    for (index, import) in module.imports.iter().enumerate() {
        u(&mut i, 1, file_id)?;
        u(&mut i, 2, index as u32)?;
        text(&mut i, 3, &import.module)?;
        text(&mut i, 4, &import.name)?;
        u(&mut i, 5, import.kind as u32)?;
        u(&mut i, 6, import.type_idx)?;
        row(&mut i)?;
    }

    let mut e = inserter(
        connection,
        "wasm_exports",
        &["file_id", "export_idx", "name", "kind", "\"index\""],
    )?;
    for (index, export) in module.exports.iter().enumerate() {
        u(&mut e, 1, file_id)?;
        u(&mut e, 2, index as u32)?;
        text(&mut e, 3, &export.name)?;
        u(&mut e, 4, export.kind as u32)?;
        u(&mut e, 5, export.index)?;
        row(&mut e)?;
    }

    let mut g = inserter(
        connection,
        "wasm_globals",
        &[
            "file_id",
            "global_idx",
            "value_type",
            "mutable",
            "init_expr_hex",
        ],
    )?;
    for (index, global) in module.globals.iter().enumerate() {
        u(&mut g, 1, file_id)?;
        u(&mut g, 2, index as u32)?;
        u(&mut g, 3, global.value_type as u32)?;
        u(&mut g, 4, u32::from(global.mutable))?;
        text(
            &mut g,
            5,
            &global
                .init_expr
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
        )?;
        row(&mut g)?;
    }

    let imported_functions = module
        .imports
        .iter()
        .filter(|import| import.kind == 0)
        .collect::<Vec<_>>();
    for (index, import) in imported_functions.iter().enumerate() {
        insert_function(
            connection,
            file_id,
            index as u32,
            true,
            import.type_idx,
            &[],
            None,
            options,
        )?;
    }
    for (index, function) in module.functions.iter().enumerate() {
        insert_function(
            connection,
            file_id,
            imported_functions.len() as u32 + index as u32,
            false,
            function.type_idx,
            &function.export_names,
            Some(function),
            options,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_function(
    connection: &Connection,
    file_id: u32,
    function_idx: u32,
    imported: bool,
    type_idx: u32,
    export_names: &[String],
    function: Option<&Function>,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let include_opcode_hex = options.include_opcode_hex;
    let code = function.and_then(|function| function.code.as_ref());
    let (opcode_count, opcode_hex) = if include_opcode_hex {
        crate::wasm::parser::opcode_summary(code)
    } else {
        (
            code.map_or(0, |code| code.instructions.len() as u32),
            String::new(),
        )
    };
    let mut f = inserter(
        connection,
        "wasm_functions",
        &[
            "file_id",
            "function_idx",
            "imported",
            "type_idx",
            "export_name",
            "code_size",
            "local_count",
            "opcode_count",
            "opcode_hex",
        ],
    )?;
    u(&mut f, 1, file_id)?;
    u(&mut f, 2, function_idx)?;
    u(&mut f, 3, u32::from(imported))?;
    u(&mut f, 4, type_idx)?;
    text(&mut f, 5, &export_names.join(","))?;
    if let Some(code) = code {
        u(&mut f, 6, code.code_size)?;
        u(&mut f, 7, code.local_count)?;
        u(&mut f, 8, opcode_count)?;
        text(&mut f, 9, &opcode_hex)?;
    } else {
        for column in 6..=9 {
            f.bind_null(column)?;
        }
    }
    row(&mut f)?;

    if include_opcode_hex {
        let mut o = inserter(
            connection,
            "wasm_method_opcodes",
            &["file_id", "function_idx", "opcode_count", "opcode_hex"],
        )?;
        u(&mut o, 1, file_id)?;
        u(&mut o, 2, function_idx)?;
        if code.is_some() {
            u(&mut o, 3, opcode_count)?;
            text(&mut o, 4, &opcode_hex)?;
        } else {
            o.bind_null(3)?;
            o.bind_null(4)?;
        }
        row(&mut o)?;
    }

    let Some(code) = code.filter(|_| options.prepare_code) else {
        return Ok(());
    };
    let mut ci = inserter(
        connection,
        "wasm_code_items",
        &[
            "file_id",
            "function_idx",
            "body_off",
            "code_size",
            "local_count",
        ],
    )?;
    u(&mut ci, 1, file_id)?;
    u(&mut ci, 2, function_idx)?;
    ci.bind_i64(3, code.body_off as i64)?;
    u(&mut ci, 4, code.code_size)?;
    u(&mut ci, 5, code.local_count)?;
    row(&mut ci)?;

    insert_instructions(
        connection,
        file_id,
        function_idx,
        code.instructions.as_slice(),
    )
}

fn insert_instructions(
    connection: &Connection,
    file_id: u32,
    function_idx: u32,
    instructions: &[Instruction],
) -> Result<()> {
    let mut calls = inserter(
        connection,
        "wasm_method_calls",
        &[
            "file_id",
            "function_idx",
            "caller",
            "callee_function_idx",
            "callee",
            "kind",
        ],
    )?;
    let mut refs = inserter(
        connection,
        "wasm_method_refs",
        &["file_id", "function_idx", "index_kind", "\"index\""],
    )?;
    let mut numbers = inserter(
        connection,
        "wasm_method_numbers",
        &[
            "file_id",
            "function_idx",
            "opcode",
            "number_type",
            "long_value",
            "double_value",
        ],
    )?;
    for instruction in instructions {
        for reference in &instruction.references {
            u(&mut refs, 1, file_id)?;
            u(&mut refs, 2, function_idx)?;
            text(&mut refs, 3, reference.kind)?;
            u(&mut refs, 4, reference.index)?;
            row(&mut refs)?;
            if reference.kind == "function" {
                u(&mut calls, 1, file_id)?;
                u(&mut calls, 2, function_idx)?;
                text(&mut calls, 3, &format!("func[{function_idx}]"))?;
                u(&mut calls, 4, reference.index)?;
                text(&mut calls, 5, &format!("func[{}]", reference.index))?;
                text(
                    &mut calls,
                    6,
                    match instruction.opcode {
                        0x12 => "return_call",
                        0xd2 => "ref.func",
                        _ => "call",
                    },
                )?;
                row(&mut calls)?;
            } else if matches!(instruction.opcode, 0x11 | 0x13) && reference.kind == "type" {
                u(&mut calls, 1, file_id)?;
                u(&mut calls, 2, function_idx)?;
                text(&mut calls, 3, &format!("func[{function_idx}]"))?;
                calls.bind_null(4)?;
                text(&mut calls, 5, &format!("type[{}]", reference.index))?;
                text(
                    &mut calls,
                    6,
                    if instruction.opcode == 0x13 {
                        "return_call_indirect"
                    } else {
                        "call_indirect"
                    },
                )?;
                row(&mut calls)?;
            }
        }
        if let Some(number) = &instruction.number {
            u(&mut numbers, 1, file_id)?;
            u(&mut numbers, 2, function_idx)?;
            u(&mut numbers, 3, instruction.opcode as u32)?;
            text(&mut numbers, 4, number.kind)?;
            numbers.bind_i64(5, number.long_value)?;
            if let Some(value) = number.double_value {
                numbers.bind_f64(6, value)?;
            } else {
                numbers.bind_null(6)?;
            }
            row(&mut numbers)?;
        }
    }
    Ok(())
}

/// Build a persistent cache by streaming rows straight into the output file
/// — the WASM counterpart of the DEX/ELF/Mach-O cache path.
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
    create_schema(&connection)?;
    connection.configure_bulk_load()?;
    connection.execute("BEGIN")?;
    crate::unified::create_views(&connection, crate::dataset::Format::Wasm)?;
    let result = (|| -> Result<()> {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let module = WasmModule::parse(&bytes)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_module(&connection, file_id as u32, path, &module, options)?;
        }
        Ok(())
    })();
    if result.is_ok() {
        let _ = connection.execute("COMMIT");
        if let Err(error) = create_indexes(&connection, options) {
            let _ = std::fs::remove_file(output);
            return Err(error);
        }
    } else {
        let _ = connection.execute("ROLLBACK");
        // Unlink the partial file; the open connection's descriptors close
        // with the process and the inode disappears with them.
        let _ = std::fs::remove_file(output);
    }
    result
}

// Indexes pay for themselves only when their table is queried.
fn create_indexes(connection: &Connection, options: &crate::dataset::LoadOptions) -> Result<()> {
    for (sql, table) in [
        (
            "CREATE INDEX idx_wasm_functions_idx ON wasm_functions(function_idx)",
            "wasm_functions",
        ),
        (
            "CREATE INDEX idx_wasm_calls_callee ON wasm_method_calls(callee)",
            "wasm_method_calls",
        ),
    ] {
        if crate::dataset::table_wanted(options, table) {
            connection.execute(sql)?;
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
    fn streaming_cache_matches_eager_counts() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/example.wasm");
        let dir = std::env::temp_dir().join(format!("quarry-wasm-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in ["wasm_functions", "wasm_exports", "wasm_method_calls"] {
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
