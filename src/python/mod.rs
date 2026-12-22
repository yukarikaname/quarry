//! CPython relational schema and .pyc loader.

pub mod dis;
pub mod opcodes;
pub mod parser;

use crate::error::{QuarryError, Result, err};
use crate::python::dis::{argrepr, decode_instructions, op_name, value_repr};
use crate::python::parser::{CodeObject, MarshalValue, PycFile};
use crate::shared::database::Database;
use crate::shared::sqlite::{Connection, inserter};
use crate::shared::table::TableSpec;
use crate::shared::vtab::{optional_text, optional_u, row, text, u};
use std::path::{Path, PathBuf};

pub const PYTHON_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "python_files",
        columns: "file_id UInt32,source_path Utf8,entry_name Utf8,magic Utf8,flags UInt32,layout Utf8",
    },
    TableSpec {
        name: "python_code_objects",
        columns: "file_id UInt32,code_idx UInt32,parent_idx UInt32,name Utf8,qualname Utf8,filename Utf8,argcount UInt32,posonlyargcount UInt32,kwonlyargcount UInt32,nlocals UInt32,stacksize UInt32,flags UInt32,firstlineno UInt32,instruction_count UInt32",
    },
    TableSpec {
        name: "python_constants",
        columns: "file_id UInt32,code_idx UInt32,const_idx UInt32,kind Utf8,value Utf8",
    },
    TableSpec {
        name: "python_names",
        columns: "file_id UInt32,code_idx UInt32,name_idx UInt32,name Utf8,kind Utf8",
    },
    TableSpec {
        name: "python_strings",
        columns: "file_id UInt32,code_idx UInt32,const_idx UInt32,value Utf8",
    },
    TableSpec {
        name: "python_instructions",
        columns: "file_id UInt32,code_idx UInt32,offset UInt32,opcode UInt32,op_name Utf8,raw_arg UInt32,arg UInt32,argrepr Utf8",
    },
    TableSpec {
        name: "python_method_calls",
        columns: "file_id UInt32,code_idx UInt32,caller Utf8,offset UInt32,callee_name Utf8,resolved UInt32,arg_count UInt32,kind Utf8",
    },
    TableSpec {
        name: "python_method_refs",
        columns: "file_id UInt32,code_idx UInt32,offset UInt32,index_kind Utf8,\"index\" UInt32,name Utf8",
    },
    TableSpec {
        name: "python_method_numbers",
        columns: "file_id UInt32,code_idx UInt32,offset UInt32,number_type Utf8,long_value Int64,double_value Float64,const_idx UInt32",
    },
    TableSpec {
        name: "python_opcodes",
        columns: "file_id UInt32,code_idx UInt32,opcode_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "python_code_items",
        columns: "file_id UInt32,code_idx UInt32,bytecode_size UInt32,local_count UInt32,exception_size UInt32",
    },
    TableSpec {
        name: "python_nested_functions",
        columns: "file_id UInt32,parent_idx UInt32,child_idx UInt32,name Utf8,qualname Utf8",
    },
];

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let connection = Connection::memory()?;
    create_schema(&connection)?;
    connection.configure_bulk_load()?;
    connection.execute("BEGIN IMMEDIATE")?;
    let mut parsed = Vec::new();
    let result = (|| {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let file = PycFile::parse(&bytes)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_file(
                &connection,
                file_id as u32,
                path,
                &file,
                options.include_opcode_hex,
            )?;
            parsed.push(file);
        }
        connection.execute("COMMIT")?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = connection.execute("ROLLBACK");
        return Err(error);
    }
    create_indexes(&connection, &options)?;
    Ok(Database {
        connection,
        path: None,
        android: None,
        jvm: None,
        android_source: None,
        jvm_source: None,
        wasm: None,
        spirv: None,
        python: Some(parsed),
        dotnet: None,
        dotnet_source: None,
    })
}

fn create_schema(connection: &Connection) -> Result<()> {
    for table in PYTHON_TABLES {
        let columns = table
            .columns
            .split(',')
            .map(|column| {
                let (name, data_type) = column.rsplit_once(' ').expect("Python schema column");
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

fn insert_file(
    connection: &Connection,
    file_id: u32,
    path: &Path,
    file: &PycFile,
    include_opcode_hex: bool,
) -> Result<()> {
    let mut f = inserter(
        connection,
        "python_files",
        &[
            "file_id",
            "source_path",
            "entry_name",
            "magic",
            "flags",
            "layout",
        ],
    )?;
    u(&mut f, 1, file_id)?;
    text(&mut f, 2, &path.display().to_string())?;
    text(
        &mut f,
        3,
        &path.file_name().unwrap_or_default().to_string_lossy(),
    )?;
    text(&mut f, 4, &format!("{:08X}", file.magic))?;
    u(&mut f, 5, file.flags)?;
    text(
        &mut f,
        6,
        &format!(
            "{} / python {}.{}",
            file.layout.name(),
            file.code.version.0,
            file.code.version.1
        ),
    )?;
    row(&mut f)?;
    let mut next_code_idx = 1usize;
    insert_code(
        connection,
        file_id,
        0,
        None,
        &mut next_code_idx,
        &file.code,
        include_opcode_hex,
    )
}

fn insert_code(
    connection: &Connection,
    file_id: u32,
    code_idx: usize,
    parent_idx: Option<usize>,
    next_code_idx: &mut usize,
    code: &CodeObject,
    include_opcode_hex: bool,
) -> Result<()> {
    debug_assert_eq!(code.localspluskinds.len(), code.localsplusnames.len());
    if code.version >= (3, 11) {
        // 3.11+ linetables always carry at least the RESUME position.
        debug_assert!(!code.linetable.is_empty());
    }
    let instructions = decode_instructions(code)?;
    let mut c = inserter(
        connection,
        "python_code_objects",
        &[
            "file_id",
            "code_idx",
            "parent_idx",
            "name",
            "qualname",
            "filename",
            "argcount",
            "posonlyargcount",
            "kwonlyargcount",
            "nlocals",
            "stacksize",
            "flags",
            "firstlineno",
            "instruction_count",
        ],
    )?;
    u(&mut c, 1, file_id)?;
    u(&mut c, 2, code_idx as u32)?;
    optional_u(&mut c, 3, parent_idx.map(|v| v as u32))?;
    text(&mut c, 4, &code.name)?;
    text(&mut c, 5, &code.qualname)?;
    text(&mut c, 6, &code.filename)?;
    u(&mut c, 7, code.argcount)?;
    u(&mut c, 8, code.posonlyargcount)?;
    u(&mut c, 9, code.kwonlyargcount)?;
    optional_u(&mut c, 10, code.nlocals)?;
    u(&mut c, 11, code.stacksize)?;
    u(&mut c, 12, code.flags)?;
    u(&mut c, 13, code.firstlineno)?;
    u(&mut c, 14, instructions.len() as u32)?;
    row(&mut c)?;

    let mut constants = inserter(
        connection,
        "python_constants",
        &["file_id", "code_idx", "const_idx", "kind", "value"],
    )?;
    let mut strings = inserter(
        connection,
        "python_strings",
        &["file_id", "code_idx", "const_idx", "value"],
    )?;
    for (index, value) in code.consts.iter().enumerate() {
        u(&mut constants, 1, file_id)?;
        u(&mut constants, 2, code_idx as u32)?;
        u(&mut constants, 3, index as u32)?;
        text(&mut constants, 4, value_kind(value))?;
        text(&mut constants, 5, &value_repr(value))?;
        row(&mut constants)?;
        if let MarshalValue::String(value) = value {
            u(&mut strings, 1, file_id)?;
            u(&mut strings, 2, code_idx as u32)?;
            u(&mut strings, 3, index as u32)?;
            text(&mut strings, 4, value)?;
            row(&mut strings)?;
        }
    }

    let mut names = inserter(
        connection,
        "python_names",
        &["file_id", "code_idx", "name_idx", "name", "kind"],
    )?;
    for (kind, values) in [
        ("global", &code.names),
        ("localplus", &code.localsplusnames),
        ("local", &code.varnames),
        ("free", &code.freevars),
        ("cell", &code.cellvars),
    ] {
        for (index, name) in values.iter().enumerate() {
            u(&mut names, 1, file_id)?;
            u(&mut names, 2, code_idx as u32)?;
            u(&mut names, 3, index as u32)?;
            text(&mut names, 4, name)?;
            text(&mut names, 5, kind)?;
            row(&mut names)?;
        }
    }

    let mut ins = inserter(
        connection,
        "python_instructions",
        &[
            "file_id", "code_idx", "offset", "opcode", "op_name", "raw_arg", "arg", "argrepr",
        ],
    )?;
    let mut calls = inserter(
        connection,
        "python_method_calls",
        &[
            "file_id",
            "code_idx",
            "caller",
            "offset",
            "callee_name",
            "resolved",
            "arg_count",
            "kind",
        ],
    )?;
    let mut refs = inserter(
        connection,
        "python_method_refs",
        &[
            "file_id",
            "code_idx",
            "offset",
            "index_kind",
            "\"index\"",
            "name",
        ],
    )?;
    let mut numbers = inserter(
        connection,
        "python_method_numbers",
        &[
            "file_id",
            "code_idx",
            "offset",
            "number_type",
            "long_value",
            "double_value",
            "const_idx",
        ],
    )?;
    for instruction in &instructions {
        u(&mut ins, 1, file_id)?;
        u(&mut ins, 2, code_idx as u32)?;
        u(&mut ins, 3, instruction.pc as u32)?;
        u(&mut ins, 4, instruction.opcode as u32)?;
        text(&mut ins, 5, op_name(code.version, instruction.opcode))?;
        u(&mut ins, 6, instruction.raw_arg as u32)?;
        u(&mut ins, 7, instruction.arg)?;
        text(&mut ins, 8, &argrepr(code, instruction)?)?;
        row(&mut ins)?;
        for reference in &instruction.references {
            u(&mut refs, 1, file_id)?;
            u(&mut refs, 2, code_idx as u32)?;
            u(&mut refs, 3, instruction.pc as u32)?;
            text(&mut refs, 4, reference.kind)?;
            u(&mut refs, 5, reference.index)?;
            optional_text(&mut refs, 6, reference.name.as_deref())?;
            row(&mut refs)?;
            if reference.kind == "call" {
                u(&mut calls, 1, file_id)?;
                u(&mut calls, 2, code_idx as u32)?;
                text(&mut calls, 3, &code.qualname)?;
                u(&mut calls, 4, instruction.pc as u32)?;
                optional_text(&mut calls, 5, reference.name.as_deref())?;
                u(&mut calls, 6, u32::from(reference.name.is_some()))?;
                u(&mut calls, 7, reference.index)?;
                text(&mut calls, 8, "call")?;
                row(&mut calls)?;
            }
        }
        if let Some(number) = &instruction.number {
            u(&mut numbers, 1, file_id)?;
            u(&mut numbers, 2, code_idx as u32)?;
            u(&mut numbers, 3, instruction.pc as u32)?;
            text(&mut numbers, 4, number.kind)?;
            numbers.bind_i64(5, number.long_value)?;
            if let Some(value) = number.double_value {
                numbers.bind_f64(6, value)?;
            } else {
                numbers.bind_null(6)?;
            }
            if let Some(reference) = instruction.references.iter().find(|r| r.kind == "const") {
                u(&mut numbers, 7, reference.index)?;
            } else {
                numbers.bind_null(7)?;
            }
            row(&mut numbers)?;
        }
    }

    let (opcode_count, opcode_hex) = if include_opcode_hex {
        crate::python::parser::opcode_summary(code)
    } else {
        ((code.bytecode.len() / 2) as u32, String::new())
    };
    let mut o = inserter(
        connection,
        "python_opcodes",
        &["file_id", "code_idx", "opcode_count", "opcode_hex"],
    )?;
    u(&mut o, 1, file_id)?;
    u(&mut o, 2, code_idx as u32)?;
    u(&mut o, 3, opcode_count)?;
    text(&mut o, 4, &opcode_hex)?;
    row(&mut o)?;

    let mut ci = inserter(
        connection,
        "python_code_items",
        &[
            "file_id",
            "code_idx",
            "bytecode_size",
            "local_count",
            "exception_size",
        ],
    )?;
    u(&mut ci, 1, file_id)?;
    u(&mut ci, 2, code_idx as u32)?;
    u(&mut ci, 3, code.bytecode.len() as u32)?;
    // Legacy layouts carry nlocals; 3.11+ carry the localsplus name list.
    u(
        &mut ci,
        4,
        code.nlocals.unwrap_or(code.localsplusnames.len() as u32),
    )?;
    u(&mut ci, 5, code.exceptiontable.len() as u32)?;
    row(&mut ci)?;

    for value in &code.consts {
        if let MarshalValue::Code(child) = value {
            let mut nested = inserter(
                connection,
                "python_nested_functions",
                &["file_id", "parent_idx", "child_idx", "name", "qualname"],
            )?;
            u(&mut nested, 1, file_id)?;
            u(&mut nested, 2, code_idx as u32)?;
            let child_idx = *next_code_idx;
            *next_code_idx += 1;
            u(&mut nested, 3, child_idx as u32)?;
            text(&mut nested, 4, &child.name)?;
            text(&mut nested, 5, &child.qualname)?;
            row(&mut nested)?;
            insert_code(
                connection,
                file_id,
                child_idx,
                Some(code_idx),
                next_code_idx,
                child,
                include_opcode_hex,
            )?;
        }
    }
    Ok(())
}

fn value_kind(value: &MarshalValue) -> &'static str {
    match value {
        MarshalValue::Null => "null",
        MarshalValue::Bool(_) => "bool",
        MarshalValue::Int(_) => "int",
        MarshalValue::Float(_) => "float",
        MarshalValue::String(_) => "string",
        MarshalValue::Bytes(_) => "bytes",
        MarshalValue::Tuple(_) => "tuple",
        MarshalValue::List(_) => "list",
        MarshalValue::Dict(_) => "dict",
        MarshalValue::Set(_) => "set",
        MarshalValue::Slice(..) => "slice",
        MarshalValue::Code(_) => "code",
        MarshalValue::Ref(_) => "ref",
        MarshalValue::Other(_) => "other",
    }
}

/// Build a persistent cache by streaming rows straight into the output file
/// — the CPython counterpart of the DEX/ELF/Mach-O cache path.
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
    crate::unified::create_views(&connection, crate::dataset::Format::Python)?;
    let result = (|| -> Result<()> {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let file = PycFile::parse(&bytes)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_file(
                &connection,
                file_id as u32,
                path,
                &file,
                options.include_opcode_hex,
            )?;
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
    if crate::dataset::table_wanted(options, "python_method_calls") {
        connection
            .execute("CREATE INDEX idx_python_calls_callee ON python_method_calls(callee_name)")?;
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
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/example.pyc");
        let dir = std::env::temp_dir().join(format!("quarry-python-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "python_code_objects",
            "python_method_calls",
            "python_strings",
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
