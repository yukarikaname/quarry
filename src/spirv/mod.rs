//! SPIR-V relational schema and binary loader.

pub mod dis;
pub mod parser;

use crate::error::{Result, err};
use crate::shared::database::Database;
use crate::shared::sqlite::{Connection, Statement, inserter};
use crate::shared::table::TableSpec;
use crate::shared::vtab::{optional_u, row, text, u};
use crate::spirv::dis::opcode_name;
use crate::spirv::parser::{Function, SpirvModule};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const SPIRV_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "spirv_files",
        columns: "file_id UInt32,source_path Utf8,entry_name Utf8,version_major UInt32,version_minor UInt32,generator UInt32,bound UInt32,instruction_count UInt32",
    },
    TableSpec {
        name: "spirv_instructions",
        columns: "file_id UInt32,instruction_idx UInt32,word_offset UInt32,opcode UInt32,op_name Utf8,word_count UInt32,result_type_id UInt32,result_id UInt32,operands_hex Utf8",
    },
    TableSpec {
        name: "spirv_types",
        columns: "file_id UInt32,result_id UInt32,opcode UInt32,op_name Utf8,operands_hex Utf8",
    },
    TableSpec {
        name: "spirv_constants",
        columns: "file_id UInt32,result_id UInt32,result_type_id UInt32,value_kind Utf8,long_value Int64,double_value Float64,words_hex Utf8",
    },
    TableSpec {
        name: "spirv_functions",
        columns: "file_id UInt32,function_id UInt32,return_type_id UInt32,control UInt32,function_type_id UInt32,entry_point_names Utf8,instruction_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "spirv_function_calls",
        columns: "file_id UInt32,function_id UInt32,caller Utf8,call_result_id UInt32,callee_function_id UInt32,callee Utf8,kind Utf8",
    },
    TableSpec {
        name: "spirv_entry_points",
        columns: "file_id UInt32,entry_point_id UInt32,execution_model UInt32,name Utf8,interface_ids Utf8",
    },
    TableSpec {
        name: "spirv_names",
        columns: "file_id UInt32,target_id UInt32,name Utf8",
    },
    TableSpec {
        name: "spirv_decorations",
        columns: "file_id UInt32,target_id UInt32,decoration UInt32,operands_hex Utf8",
    },
    TableSpec {
        name: "spirv_variables",
        columns: "file_id UInt32,result_id UInt32,result_type_id UInt32,storage_class UInt32,initializer_id UInt32",
    },
    TableSpec {
        name: "spirv_method_refs",
        columns: "file_id UInt32,function_id UInt32,index_kind Utf8,\"index\" UInt32",
    },
    TableSpec {
        name: "spirv_method_opcodes",
        columns: "file_id UInt32,function_id UInt32,opcode_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "spirv_function_bodies",
        columns: "file_id UInt32,function_id UInt32,first_instruction_idx UInt32,last_instruction_idx UInt32,word_count UInt32",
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
            let module = SpirvModule::parse(&bytes)?;
            insert_module(&connection, file_id as u32, path, &module, &options)?;
            parsed.push(module);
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
        spirv: Some(parsed),
        python: None,
        dotnet: None,
        dotnet_source: None,
    })
}

fn create_schema(connection: &Connection) -> Result<()> {
    for table in SPIRV_TABLES {
        let columns = table
            .columns
            .split(',')
            .map(|column| {
                let (name, data_type) = column.rsplit_once(' ').expect("SPIR-V schema column");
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
    module: &SpirvModule,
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
        "spirv_files",
        &[
            "file_id",
            "source_path",
            "entry_name",
            "version_major",
            "version_minor",
            "generator",
            "bound",
            "instruction_count",
        ],
    )?;
    u(&mut f, 1, file_id)?;
    text(&mut f, 2, &source)?;
    text(&mut f, 3, &entry)?;
    u(&mut f, 4, module.version_major as u32)?;
    u(&mut f, 5, module.version_minor as u32)?;
    u(&mut f, 6, module.generator)?;
    u(&mut f, 7, module.bound)?;
    u(&mut f, 8, module.instructions.len() as u32)?;
    row(&mut f)?;

    // Selective loading: the instruction walk feeds three tables at once;
    // a query that names none of them skips the whole walk.
    let want_ins = crate::dataset::table_wanted(options, "spirv_instructions");
    let want_types = crate::dataset::table_wanted(options, "spirv_types");
    let want_constants = crate::dataset::table_wanted(options, "spirv_constants");
    if want_ins || want_types || want_constants {
        let mut ins = inserter(
            connection,
            "spirv_instructions",
            &[
                "file_id",
                "instruction_idx",
                "word_offset",
                "opcode",
                "op_name",
                "word_count",
                "result_type_id",
                "result_id",
                "operands_hex",
            ],
        )?;
        let mut types = inserter(
            connection,
            "spirv_types",
            &["file_id", "result_id", "opcode", "op_name", "operands_hex"],
        )?;
        let mut constants = inserter(
            connection,
            "spirv_constants",
            &[
                "file_id",
                "result_id",
                "result_type_id",
                "value_kind",
                "long_value",
                "double_value",
                "words_hex",
            ],
        )?;
        let mut type_map = HashMap::new();
        for instruction in &module.instructions {
            let operands = if options.include_raw_operands {
                hex_words(module.operands(instruction))
            } else {
                String::new()
            };
            u(&mut ins, 1, file_id)?;
            u(&mut ins, 2, instruction.index as u32)?;
            u(&mut ins, 3, instruction.word_offset as u32)?;
            u(&mut ins, 4, instruction.opcode as u32)?;
            text(&mut ins, 5, opcode_name(instruction.opcode))?;
            u(&mut ins, 6, instruction.word_count as u32)?;
            optional_u(&mut ins, 7, instruction.result_type_id)?;
            optional_u(&mut ins, 8, instruction.result_id)?;
            text(&mut ins, 9, &operands)?;
            row(&mut ins)?;
            if (19..=39).contains(&instruction.opcode) {
                if let Some(id) = instruction.result_id {
                    type_map.insert(
                        id,
                        (instruction.opcode, module.operands(instruction).to_vec()),
                    );
                    u(&mut types, 1, file_id)?;
                    u(&mut types, 2, id)?;
                    u(&mut types, 3, instruction.opcode as u32)?;
                    text(&mut types, 4, opcode_name(instruction.opcode))?;
                    text(&mut types, 5, &operands)?;
                    row(&mut types)?;
                }
            }
            if matches!(instruction.opcode, 41..=51) {
                insert_constant(
                    &mut constants,
                    file_id,
                    instruction,
                    module.operands(instruction),
                    &type_map,
                )?;
            }
        }
    }

    if crate::dataset::table_wanted(options, "spirv_entry_points") {
        let mut entries = inserter(
            connection,
            "spirv_entry_points",
            &[
                "file_id",
                "entry_point_id",
                "execution_model",
                "name",
                "interface_ids",
            ],
        )?;
        for entry in &module.entry_points {
            u(&mut entries, 1, file_id)?;
            u(&mut entries, 2, entry.function_id)?;
            u(&mut entries, 3, entry.execution_model)?;
            text(&mut entries, 4, &entry.name)?;
            text(
                &mut entries,
                5,
                &entry
                    .interface_ids
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            )?;
            row(&mut entries)?;
        }
    }

    if crate::dataset::table_wanted(options, "spirv_names") {
        let mut names = inserter(connection, "spirv_names", &["file_id", "target_id", "name"])?;
        for (target, name) in &module.names {
            u(&mut names, 1, file_id)?;
            u(&mut names, 2, *target)?;
            text(&mut names, 3, name)?;
            row(&mut names)?;
        }
    }

    let want_decorations = crate::dataset::table_wanted(options, "spirv_decorations");
    let want_variables = crate::dataset::table_wanted(options, "spirv_variables");
    if want_decorations || want_variables {
        let mut decorations = inserter(
            connection,
            "spirv_decorations",
            &["file_id", "target_id", "decoration", "operands_hex"],
        )?;
        let mut variables = inserter(
            connection,
            "spirv_variables",
            &[
                "file_id",
                "result_id",
                "result_type_id",
                "storage_class",
                "initializer_id",
            ],
        )?;
        for instruction in &module.instructions {
            match instruction.opcode {
                71 => {
                    let words = module.operands(instruction);
                    u(&mut decorations, 1, file_id)?;
                    u(&mut decorations, 2, words[0])?;
                    u(&mut decorations, 3, words[1])?;
                    text(&mut decorations, 4, &hex_words(&words[2..]))?;
                    row(&mut decorations)?;
                }
                59 => {
                    let words = module.operands(instruction);
                    u(&mut variables, 1, file_id)?;
                    u(&mut variables, 2, words[1])?;
                    u(&mut variables, 3, words[0])?;
                    u(&mut variables, 4, words[2])?;
                    optional_u(&mut variables, 5, words.get(3).copied())?;
                    row(&mut variables)?;
                }
                _ => {}
            }
        }
    }

    for function in &module.functions {
        insert_function(connection, file_id, module, function, options)?;
    }
    Ok(())
}

fn insert_constant(
    statement: &mut Statement,
    file_id: u32,
    instruction: &crate::spirv::parser::Instruction,
    words: &[u32],
    type_map: &HashMap<u32, (u16, Vec<u32>)>,
) -> Result<()> {
    let result_type = instruction.result_type_id.unwrap_or(0);
    let result_id = instruction.result_id.unwrap_or(0);
    let mut kind = "composite";
    let mut long = None;
    let mut double = None;
    // Spec opcode mapping (40 is an unused gap): 41 OpConstantTrue,
    // 42 OpConstantFalse, 43 OpConstant, 44 OpConstantComposite,
    // 45 OpConstantSampler, 46 OpConstantNull, 47..=51 OpSpecConstant*.
    match instruction.opcode {
        41 => {
            kind = "bool";
            long = Some(1);
            double = Some(1.0);
        }
        42 => {
            kind = "bool";
            long = Some(0);
            double = Some(0.0);
        }
        46 => kind = "null",
        47..=51 => kind = "spec",
        43 => {
            if let Some((type_opcode, type_words)) = type_map.get(&result_type) {
                match type_opcode {
                    21 => {
                        let width = type_words.get(1).copied().unwrap_or(32);
                        let signed = type_words.get(2).copied().unwrap_or(0) != 0;
                        let raw = if width == 64 {
                            (words[2] as u64 | ((words.get(3).copied().unwrap_or(0) as u64) << 32))
                                as i64
                        } else {
                            words[2] as i64
                        };
                        let value = if signed && width < 64 {
                            let shift = 64 - width;
                            (raw << shift) >> shift
                        } else {
                            raw
                        };
                        kind = if signed { "int" } else { "uint" };
                        long = Some(value);
                        double = Some(value as f64);
                    }
                    22 => {
                        let width = type_words.get(1).copied().unwrap_or(32);
                        if width == 64 {
                            let bits = words[2] as u64
                                | ((words.get(3).copied().unwrap_or(0) as u64) << 32);
                            kind = "f64";
                            long = Some(bits as i64);
                            double = Some(f64::from_bits(bits));
                        } else {
                            let bits = words[2];
                            kind = "f32";
                            long = Some(bits as i64);
                            double = Some(f32::from_bits(bits) as f64);
                        }
                    }
                    _ => {}
                }
            }
        }
        // 44 OpConstantComposite and 45 OpConstantSampler keep the default
        // "composite" kind.
        _ => {}
    }
    u(statement, 1, file_id)?;
    u(statement, 2, result_id)?;
    u(statement, 3, result_type)?;
    text(statement, 4, kind)?;
    match long {
        Some(value) => statement.bind_i64(5, value)?,
        None => statement.bind_null(5)?,
    }
    match double {
        Some(value) => statement.bind_f64(6, value)?,
        None => statement.bind_null(6)?,
    }
    text(statement, 7, &hex_words(words))?;
    row(statement)
}

fn insert_function(
    connection: &Connection,
    file_id: u32,
    module: &SpirvModule,
    function: &Function,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let (opcode_count, opcode_hex) = if options.include_opcode_hex {
        crate::spirv::parser::opcode_summary(module, function)
    } else {
        (
            (function.last_instruction - function.first_instruction + 1) as u32,
            String::new(),
        )
    };
    let entry_names = module
        .entry_points
        .iter()
        .filter(|entry| entry.function_id == function.id)
        .map(|entry| entry.name.clone())
        .collect::<Vec<_>>()
        .join(",");
    if crate::dataset::table_wanted(options, "spirv_functions") {
        let mut f = inserter(
            connection,
            "spirv_functions",
            &[
                "file_id",
                "function_id",
                "return_type_id",
                "control",
                "function_type_id",
                "entry_point_names",
                "instruction_count",
                "opcode_hex",
            ],
        )?;
        u(&mut f, 1, file_id)?;
        u(&mut f, 2, function.id)?;
        u(&mut f, 3, function.return_type_id)?;
        u(&mut f, 4, function.control)?;
        u(&mut f, 5, function.function_type_id)?;
        text(&mut f, 6, &entry_names)?;
        u(&mut f, 7, opcode_count)?;
        text(&mut f, 8, &opcode_hex)?;
        row(&mut f)?;
    }

    if crate::dataset::table_wanted(options, "spirv_method_opcodes") {
        let mut o = inserter(
            connection,
            "spirv_method_opcodes",
            &["file_id", "function_id", "opcode_count", "opcode_hex"],
        )?;
        u(&mut o, 1, file_id)?;
        u(&mut o, 2, function.id)?;
        u(&mut o, 3, opcode_count)?;
        text(&mut o, 4, &opcode_hex)?;
        row(&mut o)?;
    }

    let instructions = &module.instructions[function.first_instruction..=function.last_instruction];
    if crate::dataset::table_wanted(options, "spirv_function_bodies") {
        let word_count = instructions
            .last()
            .map(|last| {
                last.word_offset + last.word_count as usize - function_word_start(module, function)
            })
            .unwrap_or(0);
        let mut b = inserter(
            connection,
            "spirv_function_bodies",
            &[
                "file_id",
                "function_id",
                "first_instruction_idx",
                "last_instruction_idx",
                "word_count",
            ],
        )?;
        u(&mut b, 1, file_id)?;
        u(&mut b, 2, function.id)?;
        u(&mut b, 3, function.first_instruction as u32)?;
        u(&mut b, 4, function.last_instruction as u32)?;
        u(&mut b, 5, word_count as u32)?;
        row(&mut b)?;
    }

    let want_calls = crate::dataset::table_wanted(options, "spirv_function_calls");
    let want_refs = crate::dataset::table_wanted(options, "spirv_method_refs");
    if want_calls || want_refs {
        let mut calls = inserter(
            connection,
            "spirv_function_calls",
            &[
                "file_id",
                "function_id",
                "caller",
                "call_result_id",
                "callee_function_id",
                "callee",
                "kind",
            ],
        )?;
        let mut refs = inserter(
            connection,
            "spirv_method_refs",
            &["file_id", "function_id", "index_kind", "\"index\""],
        )?;
        for instruction in instructions {
            if instruction.opcode == 57 {
                let words = module.operands(instruction);
                let callee = words[2];
                u(&mut calls, 1, file_id)?;
                u(&mut calls, 2, function.id)?;
                text(&mut calls, 3, &module.function_name(function.id))?;
                u(&mut calls, 4, words[1])?;
                u(&mut calls, 5, callee)?;
                text(&mut calls, 6, &module.function_name(callee))?;
                text(&mut calls, 7, "OpFunctionCall")?;
                row(&mut calls)?;
                u(&mut refs, 1, file_id)?;
                u(&mut refs, 2, function.id)?;
                text(&mut refs, 3, "function")?;
                u(&mut refs, 4, callee)?;
                row(&mut refs)?;
                for argument in &words[3..] {
                    u(&mut refs, 1, file_id)?;
                    u(&mut refs, 2, function.id)?;
                    text(&mut refs, 3, "argument")?;
                    u(&mut refs, 4, *argument)?;
                    row(&mut refs)?;
                }
            }
        }
    }
    Ok(())
}

fn function_word_start(module: &SpirvModule, function: &Function) -> usize {
    module.instructions[function.first_instruction].word_offset
}

fn hex_words(words: &[u32]) -> String {
    words
        .iter()
        .map(|word| format!("{word:08X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Build a persistent cache by streaming rows straight into the output file
/// — the SPIR-V counterpart of the DEX/ELF/Mach-O cache path.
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
    crate::unified::create_views(&connection, crate::dataset::Format::Spirv)?;
    let result = (|| -> Result<()> {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let module = SpirvModule::parse(&bytes)?;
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
    if crate::dataset::table_wanted(options, "spirv_function_calls") {
        connection.execute(
            "CREATE INDEX idx_spirv_calls_callee ON spirv_function_calls(callee_function_id)",
        )?;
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
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/example.spv");
        let dir = std::env::temp_dir().join(format!("quarry-spirv-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "spirv_functions",
            "spirv_instructions",
            "spirv_function_calls",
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
