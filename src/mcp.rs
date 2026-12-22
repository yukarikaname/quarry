//! stdio MCP server: open binary datasets (DEX/APK, JVM, WebAssembly,
//! SPIR-V, CPython, .NET, ELF) and query them with SQL.

use crate::android::TABLES;
use crate::dotnet::DOTNET_TABLES;
use crate::elf::ELF_TABLES;
use crate::error::{QuarryError, Result, err};
use crate::jvm::JVM_TABLES;
use crate::macho::MACHO_TABLES;
use crate::python::PYTHON_TABLES;
use crate::shared::database::Database;
use crate::shared::json::{self, Json};
use crate::shared::sqlite::{QueryStatement, Value};
use crate::spirv::SPIRV_TABLES;
use crate::wasm::WASM_TABLES;
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;

pub struct Server {
    datasets: BTreeMap<String, Database>,
    dataset_paths: BTreeMap<String, Vec<PathBuf>>,
    input_cache: BTreeMap<String, (String, u64, u64)>,
    next_dataset: usize,
}

impl Server {
    pub fn new() -> Self {
        Self {
            datasets: BTreeMap::new(),
            dataset_paths: BTreeMap::new(),
            input_cache: BTreeMap::new(),
            next_dataset: 1,
        }
    }

    pub fn handle(&mut self, message: &Json) -> Result<Option<Json>> {
        let id = message.get("id").cloned();
        let method = message
            .get("method")
            .and_then(Json::as_str)
            .ok_or_else(|| QuarryError("MCP message has no method".into()))?;
        let params = message.get("params").cloned().unwrap_or(Json::Null);
        if id.is_none() {
            return Ok(None);
        }
        let id = id.unwrap();
        let response = match self.dispatch(method, &params) {
            Ok(result) => Json::object([
                ("jsonrpc", Json::String("2.0".into())),
                ("id", id),
                ("result", result),
            ]),
            Err(error) => Json::object([
                ("jsonrpc", Json::String("2.0".into())),
                ("id", id),
                (
                    "error",
                    Json::object([
                        ("code", Json::Number("-32603".into())),
                        ("message", Json::String(error.to_string())),
                    ]),
                ),
            ]),
        };
        Ok(Some(response))
    }

    fn dispatch(&mut self, method: &str, params: &Json) -> Result<Json> {
        match method {
            "initialize" => {
                let protocol = params
                    .get("protocolVersion")
                    .and_then(Json::as_str)
                    .unwrap_or("2025-06-18");
                Ok(Json::object([
                    ("protocolVersion", Json::String(protocol.into())),
                    ("capabilities", Json::object([
                        ("tools", Json::object([("listChanged", Json::Bool(false))])),
                        ("resources", Json::object([("subscribe", Json::Bool(false)), ("listChanged", Json::Bool(false))])),
                    ])),
                    ("serverInfo", Json::object([("name", Json::String("quarry".into())), ("version", Json::String(env!("CARGO_PKG_VERSION").into()))])),
                    ("instructions", Json::String("Open DEX/APK inputs, then query classes, methods, strings and calls with SQL.".into())),
                ]))
            }
            "ping" => Ok(Json::Object(BTreeMap::new())),
            "tools/list" => json::parse(TOOLS_JSON),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(Json::as_str)
                    .ok_or_else(|| QuarryError("tools/call requires name".into()))?;
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or(Json::Object(BTreeMap::new()));
                match self.call_tool(name, &arguments) {
                    Ok(value) => Ok(tool_result(value, false)),
                    Err(error) => Ok(tool_result(
                        Json::object([("error", Json::String(error.to_string()))]),
                        true,
                    )),
                }
            }
            "resources/list" => json::parse(RESOURCES_JSON),
            "resources/read" => {
                let uri = params
                    .get("uri")
                    .and_then(Json::as_str)
                    .ok_or_else(|| QuarryError("resources/read requires uri".into()))?;
                let text = resource(uri)?;
                Ok(Json::object([(
                    "contents",
                    Json::Array(vec![Json::object([
                        ("type", Json::String("text".into())),
                        ("uri", Json::String(uri.into())),
                        ("text", Json::String(text)),
                        ("mimeType", Json::String("text/markdown".into())),
                    ])]),
                )]))
            }
            other => err(format!("MCP method not implemented: {other}")),
        }
    }

    fn call_tool(&mut self, name: &str, arguments: &Json) -> Result<Json> {
        match name {
            "open_dataset" => {
                let paths = arguments
                    .get("inputs")
                    .and_then(Json::as_array)
                    .ok_or_else(|| QuarryError("open_dataset requires inputs array".into()))?
                    .iter()
                    .map(|value| {
                        value
                            .as_str()
                            .map(PathBuf::from)
                            .ok_or_else(|| QuarryError("input paths must be strings".into()))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let key = paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join("|");
                let mut length = 0u64;
                let mut modified = 0u64;
                for path in &paths {
                    let metadata = std::fs::metadata(path)?;
                    length = length.saturating_add(metadata.len());
                    modified = modified.max(
                        metadata
                            .modified()
                            .ok()
                            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                            .map_or(0, |duration| duration.as_secs()),
                    );
                }
                if let Some((cached_id, cached_length, cached_modified)) =
                    self.input_cache.get(&key)
                {
                    if *cached_length == length
                        && *cached_modified == modified
                        && self.datasets.contains_key(cached_id)
                    {
                        return Ok(Json::object([
                            ("dataset_id", Json::String(cached_id.clone())),
                            ("input_count", Json::Number(paths.len().to_string())),
                            ("reused", Json::Bool(true)),
                        ]));
                    }
                }
                let id = format!("dataset-{}", self.next_dataset);
                self.next_dataset += 1;
                let database =
                    crate::dataset::open_interactive(&paths, crate::dataset::LoadOptions::full())?;
                self.datasets.insert(id.clone(), database);
                self.dataset_paths.insert(id.clone(), paths.clone());
                self.input_cache.insert(key, (id.clone(), length, modified));
                Ok(Json::object([
                    ("dataset_id", Json::String(id)),
                    ("input_count", Json::Number(paths.len().to_string())),
                    ("reused", Json::Bool(false)),
                ]))
            }
            "list_datasets" => Ok(Json::object([(
                "datasets",
                Json::Array(
                    self.datasets
                        .keys()
                        .map(|id| Json::object([("dataset_id", Json::String(id.clone()))]))
                        .collect(),
                ),
            )])),
            "close_dataset" => {
                let id = required_string(arguments, "dataset_id")?;
                let closed = self.datasets.remove(id).is_some();
                self.dataset_paths.remove(id);
                self.input_cache
                    .retain(|_, (cached_id, _, _)| cached_id != id);
                Ok(Json::object([
                    ("dataset_id", Json::String(id.into())),
                    ("closed", Json::Bool(closed)),
                ]))
            }
            "list_tables" => Ok(Json::object([(
                "tables",
                Json::Array(
                    TABLES
                        .iter()
                        .chain(JVM_TABLES.iter())
                        .chain(WASM_TABLES.iter())
                        .chain(SPIRV_TABLES.iter())
                        .chain(PYTHON_TABLES.iter())
                        .chain(DOTNET_TABLES.iter())
                        .chain(ELF_TABLES.iter())
                        .chain(MACHO_TABLES.iter())
                        .map(|table| Json::String(table.name.into()))
                        .collect(),
                ),
            )])),
            "describe_table" => {
                let name = required_string(arguments, "name")?;
                let table = TABLES
                    .iter()
                    .chain(JVM_TABLES.iter())
                    .chain(WASM_TABLES.iter())
                    .chain(SPIRV_TABLES.iter())
                    .chain(PYTHON_TABLES.iter())
                    .chain(DOTNET_TABLES.iter())
                    .chain(ELF_TABLES.iter())
                    .chain(MACHO_TABLES.iter())
                    .find(|table| table.name == name)
                    .ok_or_else(|| QuarryError(format!("unknown table '{name}'")))?;
                let columns = table
                    .columns
                    .split(',')
                    .map(|column| {
                        let (name, data_type) = column.rsplit_once(' ').expect("schema column");
                        Json::object([
                            ("name", Json::String(name.trim_matches('"').into())),
                            ("data_type", Json::String(data_type.into())),
                            ("nullable", Json::Bool(true)),
                        ])
                    })
                    .collect();
                Ok(Json::object([
                    ("name", Json::String(name.into())),
                    ("columns", Json::Array(columns)),
                ]))
            }
            "decode" => {
                let id = required_string(arguments, "dataset_id")?;
                // A lazily opened Android or JVM dataset keeps no parsed
                // artifact in memory, and decoding disassembles from the
                // parsed form — materialize the dataset eagerly the first
                // time a method is decoded, then swap it in for later calls.
                if let Some(paths) = self.dataset_paths.get(id).cloned() {
                    let format = crate::dataset::detect(&paths)?;
                    let lazy = match format {
                        crate::dataset::Format::Android => self
                            .datasets
                            .get(id)
                            .map(|database| database.android.is_none())
                            .unwrap_or(false),
                        crate::dataset::Format::Jvm => self
                            .datasets
                            .get(id)
                            .map(|database| database.jvm_source.is_none())
                            .unwrap_or(false),
                        crate::dataset::Format::Wasm => self
                            .datasets
                            .get(id)
                            .map(|database| database.wasm.is_none())
                            .unwrap_or(false),
                        _ => false,
                    };
                    if lazy {
                        let database = crate::dataset::open_dataset_with_options(
                            &paths,
                            crate::dataset::LoadOptions::full(),
                        )?;
                        self.datasets.insert(id.into(), database);
                    }
                }
                let database = self
                    .datasets
                    .get(id)
                    .ok_or_else(|| QuarryError(format!("unknown dataset '{id}'")))?;
                let file_id = arguments
                    .get("file_id")
                    .and_then(Json::as_usize)
                    .unwrap_or(0);
                let method = required_string(arguments, "method")?;
                let reparsed_dex;
                let (text, mode) = if let Some(files) = database.python.as_ref() {
                    let file = files.get(file_id).ok_or_else(|| {
                        QuarryError(format!("Python file_id {file_id} is out of range"))
                    })?;
                    let code =
                        crate::python::dis::find_code(&file.code, method).ok_or_else(|| {
                            QuarryError(format!("Python code object not found: {method}"))
                        })?;
                    (crate::python::dis::decode_code(code)?, "python-dis")
                } else if let Some(modules) = database.spirv.as_ref() {
                    let module = modules.get(file_id).ok_or_else(|| {
                        QuarryError(format!("SPIR-V file_id {file_id} is out of range"))
                    })?;
                    let function_id = crate::spirv::dis::find_function(module, method)?;
                    (
                        crate::spirv::dis::decode_function(module, function_id)?,
                        "spirv",
                    )
                } else if let Some(modules) = database.wasm.as_ref() {
                    let module = modules.get(file_id).ok_or_else(|| {
                        QuarryError(format!("WASM file_id {file_id} is out of range"))
                    })?;
                    let function_idx = crate::wasm::wat::find_function(module, method)?;
                    (
                        crate::wasm::wat::decode_function(module, function_idx)?,
                        "wat",
                    )
                } else if let Some(classes) =
                    database.jvm.as_ref().filter(|classes| !classes.is_empty())
                {
                    let class = classes.get(file_id).ok_or_else(|| {
                        QuarryError(format!("JVM file_id {file_id} is out of range"))
                    })?;
                    let method_idx = crate::jvm::javap::find_method(class, method)?;
                    (
                        crate::jvm::javap::decode_method(class, method_idx)?,
                        "javap",
                    )
                } else if let Some(assemblies) = database.dotnet.as_ref() {
                    let assembly = assemblies.get(file_id).ok_or_else(|| {
                        QuarryError(format!(".NET file_id {file_id} is out of range"))
                    })?;
                    let source = database
                        .dotnet_source
                        .as_ref()
                        .and_then(|inputs| inputs.get(file_id))
                        .ok_or_else(|| {
                            QuarryError(format!(
                                ".NET source bytes for file_id {file_id} are unavailable"
                            ))
                        })?;
                    let row = crate::dotnet::find_method(assembly, method)?;
                    let body = assembly.method_body(&source.bytes, row)?;
                    let mut decoded = format!(".maxstack {}\n", body.max_stack);
                    crate::dotnet::cil::decode_method(assembly, &body, &mut decoded)?;
                    (decoded, "cil")
                } else if let Some(inputs) = database.jvm_source.as_ref() {
                    let input = inputs.get(file_id).ok_or_else(|| {
                        QuarryError(format!("JVM file_id {file_id} is out of range"))
                    })?;
                    let class =
                        crate::jvm::parser::ClassFile::parse(&input.bytes).map_err(|e| {
                            QuarryError(format!("{}!{}: {e}", input.source_path, input.entry_name))
                        })?;
                    let method_idx = crate::jvm::javap::find_method(&class, method)?;
                    (
                        crate::jvm::javap::decode_method(&class, method_idx)?,
                        "javap",
                    )
                } else {
                    let dex = if let Some(files) =
                        database.android.as_ref().filter(|files| !files.is_empty())
                    {
                        files.get(file_id).ok_or_else(|| {
                            QuarryError(format!("DEX file_id {file_id} is out of range"))
                        })?
                    } else if let Some(inputs) = database.android_source.as_ref() {
                        let input = inputs.get(file_id).ok_or_else(|| {
                            QuarryError(format!("DEX file_id {file_id} is out of range"))
                        })?;
                        reparsed_dex =
                            crate::android::dex::Dex::parse(&input.bytes).map_err(|e| {
                                QuarryError(format!(
                                    "{}!{}: {e}",
                                    input.source_path, input.entry_name
                                ))
                            })?;
                        &reparsed_dex
                    } else {
                        return err(
                            "decode supports DEX/APK, JVM, WebAssembly, SPIR-V, CPython and .NET datasets; ELF and Mach-O inputs expose metadata only (no disassembly) — query elf_symbols/elf_sections/elf_relocations/elf_dynamic or macho_symbols/macho_sections/macho_segments instead",
                        );
                    };
                    let dex_bytes = database
                        .android_source
                        .as_ref()
                        .and_then(|inputs| inputs.get(file_id))
                        .map(|input| input.bytes.as_slice())
                        .ok_or_else(|| {
                            QuarryError(format!(
                                "DEX source bytes for file_id {file_id} are unavailable"
                            ))
                        })?;
                    let method_idx = crate::android::smali::find_method(dex, method)?;
                    (
                        crate::android::smali::decode_method(dex_bytes, dex, method_idx)?,
                        "smali",
                    )
                };
                Ok(Json::object([
                    ("dataset_id", Json::String(id.into())),
                    ("file_id", Json::Number(file_id.to_string())),
                    ("method", Json::String(method.into())),
                    ("mode", Json::String(mode.into())),
                    ("smali", Json::String(text)),
                ]))
            }
            "query" => {
                let id = required_string(arguments, "dataset_id")?;
                let database = self
                    .datasets
                    .get(id)
                    .ok_or_else(|| QuarryError(format!("unknown dataset '{id}'")))?;
                let offset = arguments
                    .get("offset")
                    .and_then(Json::as_usize)
                    .unwrap_or(0);
                let limit = arguments
                    .get("limit")
                    .and_then(Json::as_usize)
                    .unwrap_or(200)
                    .min(1000);
                let compact = arguments
                    .get("compact")
                    .and_then(Json::as_bool)
                    .unwrap_or(false);
                let scripts = string_array(
                    arguments
                        .get("sql")
                        .ok_or_else(|| QuarryError("query requires sql".into()))?,
                )?;
                let mut statements = Vec::new();
                for script in scripts {
                    statements.extend(database.query(&script, offset, limit)?);
                }
                let rows = statements
                    .iter()
                    .enumerate()
                    .map(|(index, statement)| statement_json(statement, index, compact))
                    .collect();
                Ok(Json::object([
                    ("dataset_id", Json::String(id.into())),
                    ("statements", Json::Array(rows)),
                ]))
            }
            other => err(format!("unknown tool '{other}'")),
        }
    }
}

fn required_string<'a>(arguments: &'a Json, key: &str) -> Result<&'a str> {
    arguments
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| QuarryError(format!("{key} must be a string")))
}

fn string_array(value: &Json) -> Result<Vec<String>> {
    match value {
        Json::String(value) => Ok(vec![value.clone()]),
        Json::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| QuarryError("sql entries must be strings".into()))
            })
            .collect(),
        _ => err("sql must be a string or an array of strings"),
    }
}

fn statement_json(statement: &QueryStatement, index: usize, compact: bool) -> Json {
    if compact {
        return Json::object([
            ("statement_index", Json::Number(index.to_string())),
            (
                "kind",
                Json::String(if statement.columns.is_empty() {
                    "execute".into()
                } else {
                    "query".into()
                }),
            ),
            (
                "columns",
                Json::Array(
                    statement
                        .columns
                        .iter()
                        .map(|column| Json::String(column.name.clone()))
                        .collect(),
                ),
            ),
            (
                "rows",
                Json::Array(
                    statement
                        .rows
                        .iter()
                        .map(|row| {
                            Json::Array(
                                row.iter()
                                    .map(|value| match value {
                                        Value::Null => Json::Null,
                                        Value::Int64(number) => Json::String(number.to_string()),
                                        Value::Float64(number) => {
                                            if number.is_finite() {
                                                Json::Number(number.to_string())
                                            } else {
                                                Json::Null
                                            }
                                        }
                                        Value::Text(text) => Json::String(text.clone()),
                                        Value::Blob(hex) => Json::String(hex.clone()),
                                        // Never reached: xColumn resolves arena refs.
                                        Value::Ref(offset, len) => {
                                            Json::String(format!("<arena ref {offset}+{len}>"))
                                        }
                                    })
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .collect(),
                ),
            ),
            ("total_rows", Json::Number(statement.total_rows.to_string())),
            (
                "offset",
                Json::Number(statement.next_offset.unwrap_or(0).to_string()),
            ),
            (
                "next_offset",
                statement
                    .next_offset
                    .map_or(Json::Null, |value| Json::Number(value.to_string())),
            ),
            ("truncated", Json::Bool(statement.next_offset.is_some())),
        ]);
    }
    let columns = statement
        .columns
        .iter()
        .map(|column| {
            Json::object([
                ("name", Json::String(column.name.clone())),
                ("data_type", Json::String(column.data_type.clone())),
                ("nullable", Json::Bool(true)),
            ])
        })
        .collect();
    let rows = statement
        .rows
        .iter()
        .map(|row| {
            Json::Array(
                row.iter()
                    .map(|value| match value {
                        Value::Null => Json::object([
                            ("type", Json::String("null".into())),
                            ("value", Json::Null),
                        ]),
                        Value::Int64(number) => Json::object([
                            ("type", Json::String("int64".into())),
                            ("value", Json::String(number.to_string())),
                        ]),
                        Value::Float64(number) => Json::object([
                            ("type", Json::String("float64".into())),
                            (
                                "value",
                                if number.is_finite() {
                                    Json::Number(number.to_string())
                                } else {
                                    Json::Null
                                },
                            ),
                        ]),
                        Value::Text(text) => Json::object([
                            ("type", Json::String("utf8".into())),
                            ("value", Json::String(text.clone())),
                        ]),
                        Value::Blob(hex) => Json::object([
                            ("type", Json::String("binary".into())),
                            ("value", Json::String(hex.clone())),
                        ]),
                        // Never reached: xColumn resolves arena refs.
                        Value::Ref(offset, len) => Json::object([
                            ("type", Json::String("error".into())),
                            (
                                "value",
                                Json::String(format!("unresolved arena ref {offset}+{len}")),
                            ),
                        ]),
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    Json::object([
        ("statement_index", Json::Number(index.to_string())),
        (
            "kind",
            Json::String(if statement.columns.is_empty() {
                "execute".into()
            } else {
                "query".into()
            }),
        ),
        ("columns", Json::Array(columns)),
        ("rows", Json::Array(rows)),
        ("total_rows", Json::Number(statement.total_rows.to_string())),
        (
            "offset",
            Json::Number(statement.next_offset.unwrap_or(0).to_string()),
        ),
        (
            "next_offset",
            statement
                .next_offset
                .map_or(Json::Null, |value| Json::Number(value.to_string())),
        ),
        ("truncated", Json::Bool(statement.next_offset.is_some())),
    ])
}

fn tool_result(value: Json, is_error: bool) -> Json {
    let text = value.stringify();
    Json::object([
        (
            "content",
            Json::Array(vec![Json::object([
                ("type", Json::String("text".into())),
                ("text", Json::String(text)),
            ])]),
        ),
        ("structuredContent", value),
        ("isError", Json::Bool(is_error)),
    ])
}

fn schema_markdown(title: &str, tables: &[crate::shared::table::TableSpec]) -> String {
    let mut text = format!("# Quarry {title} schema\n\n");
    for table in tables {
        text.push_str(&format!(
            "## {}\n\n| Column | Type |\n|---|---|\n",
            table.name
        ));
        for column in table.columns.split(',') {
            let (name, data_type) = column.rsplit_once(' ').expect("schema column");
            text.push_str(&format!("| {} | {} |\n", name.trim_matches('"'), data_type));
        }
        text.push('\n');
    }
    text
}

fn resource(uri: &str) -> Result<String> {
    match uri {
        "quarry://README.md" => Ok(include_str!("../README.md").into()),
        // Deprecated alias for quarry://schema/android.md.
        "quarry://sql/schema.md" => Ok(schema_markdown("DEX/APK", TABLES)),
        "quarry://schema/android.md" => Ok(schema_markdown("DEX/APK", TABLES)),
        "quarry://schema/jvm.md" => Ok(schema_markdown("JVM", JVM_TABLES)),
        "quarry://schema/wasm.md" => Ok(schema_markdown("WebAssembly", WASM_TABLES)),
        "quarry://schema/spirv.md" => Ok(schema_markdown("SPIR-V", SPIRV_TABLES)),
        "quarry://schema/python.md" => Ok(schema_markdown("CPython", PYTHON_TABLES)),
        "quarry://schema/dotnet.md" => Ok(schema_markdown(".NET", DOTNET_TABLES)),
        "quarry://schema/elf.md" => Ok(schema_markdown("ELF", ELF_TABLES)),
        "quarry://schema/macho.md" => Ok(schema_markdown("Mach-O", MACHO_TABLES)),
        other => err(format!("unknown resource '{other}'")),
    }
}

pub fn serve() -> Result<()> {
    let stdin = std::io::stdin();
    let mut server = Server::new();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let message = json::parse(&line)?;
        if let Some(response) = server.handle(&message)? {
            writeln!(stdout, "{}", response.stringify())?;
            stdout.flush()?;
        }
    }
    Ok(())
}

const TOOLS_JSON: &str = r#"{
  "tools": [
    {"name":"open_dataset","description":"Open local binaries as a reusable SQL dataset. Supported: DEX/APK/JAR/ZIP (Android), JVM .class/.jar, WebAssembly .wasm, SPIR-V .spv, CPython .pyc (3.11+), .NET assemblies (PE/CLI), ELF binaries and Mach-O binaries (metadata only, no disassembly). Read quarry://schema/<format>.md for tables and quarry://README.md for usage.","inputSchema":{"type":"object","properties":{"inputs":{"type":"array","items":{"type":"string"}},"timeout_ms":{"type":"integer"}},"required":["inputs"]}},
    {"name":"decode","description":"Disassemble one method: smali (DEX), javap-style (JVM), WAT (WebAssembly), SPIR-V text, dis-style (CPython), or CIL (.NET). For DEX the method key is the `descriptor` column of the `methods` table.","inputSchema":{"type":"object","properties":{"dataset_id":{"type":"string"},"file_id":{"type":"integer"},"method":{"type":"string"}},"required":["dataset_id","method"]}},
    {"name":"query","description":"Run read-only SQL statements against a dataset","inputSchema":{"type":"object","properties":{"dataset_id":{"type":"string"},"sql":{"type":"array","items":{"type":"string"}},"limit":{"type":"integer"},"offset":{"type":"integer"},"compact":{"type":"boolean"}},"required":["dataset_id","sql"]}},
    {"name":"list_datasets","description":"List open datasets","inputSchema":{"type":"object","properties":{}}},
    {"name":"close_dataset","description":"Close a dataset and release its resources","inputSchema":{"type":"object","properties":{"dataset_id":{"type":"string"}},"required":["dataset_id"]}},
    {"name":"list_tables","description":"List SQL tables of the open datasets (all supported formats)","inputSchema":{"type":"object","properties":{}}},
    {"name":"describe_table","description":"Describe one SQL table (columns and types)","inputSchema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}
  ]
}"#;

const RESOURCES_JSON: &str = r#"{
  "resources": [
    {"name":"Quarry README","uri":"quarry://README.md","mimeType":"text/markdown"},
    {"name":"DEX/APK schema","uri":"quarry://schema/android.md","mimeType":"text/markdown"},
    {"name":"JVM schema","uri":"quarry://schema/jvm.md","mimeType":"text/markdown"},
    {"name":"WebAssembly schema","uri":"quarry://schema/wasm.md","mimeType":"text/markdown"},
    {"name":"SPIR-V schema","uri":"quarry://schema/spirv.md","mimeType":"text/markdown"},
    {"name":"CPython schema","uri":"quarry://schema/python.md","mimeType":"text/markdown"},
    {"name":".NET schema","uri":"quarry://schema/dotnet.md","mimeType":"text/markdown"},
    {"name":"ELF schema","uri":"quarry://schema/elf.md","mimeType":"text/markdown"},
    {"name":"Mach-O schema","uri":"quarry://schema/macho.md","mimeType":"text/markdown"}
  ]
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializes_and_lists_schema() {
        let mut server = Server::new();
        let init =
            json::parse(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
        let response = server.handle(&init).unwrap().unwrap();
        assert!(response.stringify().contains("quarry"));
        let tables = server.call_tool("list_tables", &Json::Null).unwrap();
        assert!(tables.stringify().contains("method_calls"));
        let description = server
            .call_tool(
                "describe_table",
                &json::parse(r#"{"name":"classes"}"#).unwrap(),
            )
            .unwrap();
        assert!(description.stringify().contains("class_def_idx"));
    }

    #[test]
    fn lists_and_serves_all_format_resources() {
        let mut server = Server::new();
        let listed = server
            .handle(
                &json::parse(r#"{"jsonrpc":"2.0","id":1,"method":"resources/list","params":{}}"#)
                    .unwrap(),
            )
            .unwrap()
            .unwrap();
        let text = listed.stringify();
        for uri in [
            "quarry://schema/android.md",
            "quarry://schema/jvm.md",
            "quarry://schema/wasm.md",
            "quarry://schema/spirv.md",
            "quarry://schema/python.md",
            "quarry://schema/dotnet.md",
            "quarry://schema/elf.md",
            "quarry://schema/macho.md",
        ] {
            assert!(text.contains(uri), "resources/list missing {uri}");
        }
        for (uri, needle) in [
            ("quarry://schema/dotnet.md", "dotnet_methods"),
            ("quarry://schema/wasm.md", "wasm_exports"),
            ("quarry://schema/elf.md", "elf_symbols"),
            ("quarry://schema/macho.md", "macho_symbols"),
        ] {
            let read = server
                .handle(&json::parse(&format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
                ))
                .unwrap())
                .unwrap()
                .unwrap();
            assert!(
                read.stringify().contains(needle),
                "resource {uri} missing '{needle}'"
            );
        }
        // The deprecated alias keeps working.
        let alias = server
            .handle(&json::parse(
                r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"quarry://sql/schema.md"}}"#,
            )
            .unwrap())
            .unwrap()
            .unwrap();
        assert!(alias.stringify().contains("method_calls"));
    }

    #[test]
    fn opens_queries_and_closes_real_dataset() {
        let input = format!("{}/tests/fixtures/minimal.apk", env!("CARGO_MANIFEST_DIR"));
        let mut server = Server::new();
        let opened = server
            .call_tool(
                "open_dataset",
                &json::parse(&format!(r#"{{"inputs":["{input}"]}}"#)).unwrap(),
            )
            .unwrap();
        assert!(opened.stringify().contains("dataset-1"));
        let reopened = server
            .call_tool(
                "open_dataset",
                &json::parse(&format!(r#"{{"inputs":["{input}"]}}"#)).unwrap(),
            )
            .unwrap();
        assert!(reopened.stringify().contains("dataset-1"), "{reopened:?}");
        assert!(
            reopened.stringify().contains("\"reused\":true"),
            "{reopened:?}"
        );
        assert_eq!(server.datasets.len(), 1);
        let query = server.call_tool("query", &json::parse(r#"{"dataset_id":"dataset-1","sql":["select descriptor from classes","select method,callee from method_calls"]}"#).unwrap()).unwrap();
        let text = query.stringify();
        assert!(text.contains("LExample;"), "{text}");
        let compact = server.call_tool("query", &json::parse(r#"{"dataset_id":"dataset-1","sql":["select descriptor from classes"],"compact":true}"#).unwrap()).unwrap();
        assert!(compact.stringify().len() < text.len());
        let decoded = server
            .call_tool(
                "decode",
                &json::parse(r#"{"dataset_id":"dataset-1","method":"LExample;->foo()V"}"#).unwrap(),
            )
            .unwrap();
        assert!(decoded.stringify().contains("invoke-static"), "{decoded:?}");
        assert!(text.contains("LExample;->bar()V"), "{text}");
        let closed = server
            .call_tool(
                "close_dataset",
                &json::parse(r#"{"dataset_id":"dataset-1"}"#).unwrap(),
            )
            .unwrap();
        assert!(closed.stringify().contains("true"));
    }
}
