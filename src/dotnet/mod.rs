//! .NET assembly relational schema and loader.
//!
//! Tables expose metadata (types, methods, fields, parameters, member
//! references, #US user strings) so agents can query a .NET assembly with
//! SQL; IL decoding goes through `cil_dis` via the `decode` command.

pub mod cil;
pub mod parser;
pub mod signature;

use crate::dotnet::parser::{AssemblyInfo, Cell, DotnetAssembly};
use crate::error::{QuarryError, Result, err};
use crate::shared::database::Database;
use crate::shared::sqlite::{Connection, inserter};
use crate::shared::table::TableSpec;
use crate::shared::vtab::{row, text, u};
use std::path::{Path, PathBuf};

pub const DOTNET_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "dotnet_files",
        columns: "file_id UInt32,source_path Utf8,entry_name Utf8,machine UInt32,pe32_plus UInt32,runtime_version Utf8,assembly_name Utf8,assembly_version Utf8,assembly_culture Utf8,module_name Utf8,module_mvid Utf8,typedef_count UInt32,method_count UInt32,field_count UInt32,typeref_count UInt32,memberref_count UInt32",
    },
    TableSpec {
        name: "dotnet_types",
        columns: "file_id UInt32,type_id UInt32,kind Utf8,name Utf8,namespace Utf8,full_name Utf8,flags UInt32,extends Utf8,method_count UInt32,field_count UInt32",
    },
    TableSpec {
        name: "dotnet_methods",
        columns: "file_id UInt32,method_idx UInt32,class_type_id UInt32,class_name Utf8,name Utf8,flags UInt32,rva UInt32,code_size UInt32,signature_hex Utf8,has_body UInt32,signature Utf8",
    },
    TableSpec {
        name: "dotnet_fields",
        columns: "file_id UInt32,field_idx UInt32,class_type_id UInt32,class_name Utf8,name Utf8,flags UInt32,signature_hex Utf8,signature Utf8",
    },
    TableSpec {
        name: "dotnet_method_params",
        columns: "file_id UInt32,method_idx UInt32,sequence UInt32,name Utf8,flags UInt32",
    },
    TableSpec {
        name: "dotnet_member_refs",
        columns: "file_id UInt32,memberref_idx UInt32,class_display Utf8,name Utf8,signature_hex Utf8,signature Utf8",
    },
    TableSpec {
        name: "dotnet_method_calls",
        columns: "file_id UInt32,method_idx UInt32,opcode Utf8,callee_kind Utf8,callee_method_idx UInt32,callee_memberref_idx UInt32,callee Utf8",
    },
    TableSpec {
        name: "dotnet_locals",
        columns: "file_id UInt32,method_idx UInt32,ordinal UInt32,type Utf8",
    },
    TableSpec {
        name: "dotnet_user_strings",
        columns: "file_id UInt32,string_idx UInt32,offset UInt32,value Utf8",
    },
];

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let connection = Connection::memory()?;
    create_schema(&connection)?;
    connection.configure_bulk_load()?;
    connection.execute("BEGIN IMMEDIATE")?;
    let mut assemblies = Vec::new();
    let mut inputs = Vec::new();
    let result = (|| {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let assembly = DotnetAssembly::parse(&bytes)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_assembly(
                &connection,
                file_id as u32,
                path,
                &bytes,
                &assembly,
                &options,
            )?;
            inputs.push(crate::dotnet::parser::DotnetInput { bytes });
            assemblies.push(assembly);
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
        python: None,
        dotnet: Some(assemblies),
        dotnet_source: Some(inputs),
    })
}

fn create_schema(connection: &Connection) -> Result<()> {
    for table in DOTNET_TABLES {
        let columns = table
            .columns
            .split(',')
            .map(|column| {
                let (name, data_type) = column.rsplit_once(' ').expect("dotnet schema column");
                let storage = if data_type.starts_with("Utf8") {
                    "TEXT"
                } else {
                    data_type
                };
                format!("{name} {storage}")
            })
            .collect::<Vec<_>>()
            .join(",");
        connection.execute(&format!("CREATE TABLE {} ({columns})", table.name))?;
    }
    Ok(())
}

fn insert_assembly(
    connection: &Connection,
    file_id: u32,
    path: &Path,
    bytes: &[u8],
    assembly: &DotnetAssembly,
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
        "dotnet_files",
        &[
            "file_id",
            "source_path",
            "entry_name",
            "machine",
            "pe32_plus",
            "runtime_version",
            "assembly_name",
            "assembly_version",
            "assembly_culture",
            "module_name",
            "module_mvid",
            "typedef_count",
            "method_count",
            "field_count",
            "typeref_count",
            "memberref_count",
        ],
    )?;
    let AssemblyInfo {
        name: assembly_name,
        version: assembly_version,
        culture: assembly_culture,
    } = assembly.assembly.clone().unwrap_or(AssemblyInfo {
        name: String::new(),
        version: String::new(),
        culture: String::new(),
    });
    u(&mut f, 1, file_id)?;
    text(&mut f, 2, &source)?;
    text(&mut f, 3, &entry)?;
    u(&mut f, 4, assembly.machine as u32)?;
    u(&mut f, 5, u32::from(assembly.pe32_plus))?;
    text(&mut f, 6, &assembly.runtime_version)?;
    text(&mut f, 7, &assembly_name)?;
    text(&mut f, 8, &assembly_version)?;
    text(&mut f, 9, &assembly_culture)?;
    text(&mut f, 10, &assembly.module_name)?;
    text(&mut f, 11, assembly.module_mvid.as_deref().unwrap_or(""))?;
    u(&mut f, 12, assembly.table(0x02).len() as u32)?;
    u(&mut f, 13, assembly.table(0x06).len() as u32)?;
    u(&mut f, 14, assembly.table(0x04).len() as u32)?;
    u(&mut f, 15, assembly.table(0x01).len() as u32)?;
    u(&mut f, 16, assembly.table(0x0A).len() as u32)?;
    row(&mut f)?;

    // Selective loading: IL decoding (method calls, locals) is the heavy
    // part of a .NET build; a query that does not name those tables never
    // pays for it. Same idea as the DEX loader's gated context vectors.
    if crate::dataset::table_wanted(options, "dotnet_types") {
        insert_types(connection, file_id, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_methods") {
        insert_methods(connection, file_id, bytes, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_fields") {
        insert_fields(connection, file_id, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_method_params") {
        insert_params(connection, file_id, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_member_refs") {
        insert_member_refs(connection, file_id, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_method_calls") {
        insert_method_calls(connection, file_id, bytes, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_locals") {
        insert_locals(connection, file_id, bytes, assembly)?;
    }
    if crate::dataset::table_wanted(options, "dotnet_user_strings") {
        insert_user_strings(connection, file_id, assembly)?;
    }
    Ok(())
}

/// Every string literal in the #US heap, in heap order. The `offset` column
/// carries the value `ldstr` metadata tokens reference (0x70000000 | offset),
/// so a decoded string can be tied back to its call sites.
fn insert_user_strings(
    connection: &Connection,
    file_id: u32,
    assembly: &DotnetAssembly,
) -> Result<()> {
    let mut s = inserter(
        connection,
        "dotnet_user_strings",
        &["file_id", "string_idx", "offset", "value"],
    )?;
    for (string_idx, entry) in assembly.user_strings()?.iter().enumerate() {
        u(&mut s, 1, file_id)?;
        u(&mut s, 2, string_idx as u32)?;
        u(&mut s, 3, entry.offset)?;
        text(&mut s, 4, &entry.value)?;
        row(&mut s)?;
    }
    Ok(())
}

/// Decode every method body's IL and record each call-family instruction as
/// an edge from the caller to its resolved callee. Methods whose body cannot
/// be read (abstract, P/Invoke, or malformed IL) contribute no edges, matching
/// the lenient posture of [`insert_methods`].
fn insert_method_calls(
    connection: &Connection,
    file_id: u32,
    bytes: &[u8],
    assembly: &DotnetAssembly,
) -> Result<()> {
    let mut c = inserter(
        connection,
        "dotnet_method_calls",
        &[
            "file_id",
            "method_idx",
            "opcode",
            "callee_kind",
            "callee_method_idx",
            "callee_memberref_idx",
            "callee",
        ],
    )?;
    for method_row in 0..assembly.table(0x06).len() {
        let Ok(body) = assembly.method_body(bytes, method_row) else {
            continue;
        };
        let Ok(edges) = crate::dotnet::cil::collect_call_edges(assembly, &body) else {
            continue;
        };
        for edge in edges {
            u(&mut c, 1, file_id)?;
            u(&mut c, 2, method_row as u32)?;
            text(&mut c, 3, edge.opcode)?;
            text(&mut c, 4, edge.callee_kind)?;
            u(&mut c, 5, edge.callee_method_idx)?;
            u(&mut c, 6, edge.callee_memberref_idx)?;
            text(&mut c, 7, &edge.callee)?;
            row(&mut c)?;
        }
    }
    Ok(())
}

/// Local variable types per method, via the fat body header's local variable
/// signature token → StandAloneSig blob. Methods without locals (tiny bodies,
/// abstract/P/Invoke, or unreadable bodies) contribute no rows, matching the
/// lenient posture of [`insert_methods`].
fn insert_locals(
    connection: &Connection,
    file_id: u32,
    bytes: &[u8],
    assembly: &DotnetAssembly,
) -> Result<()> {
    let mut l = inserter(
        connection,
        "dotnet_locals",
        &["file_id", "method_idx", "ordinal", "type"],
    )?;
    let standalones = assembly.table(0x11);
    for (method_row, cells) in assembly.table(0x06).iter().enumerate() {
        let rva = match cells.first() {
            Some(Cell::U4(value)) => *value,
            _ => 0,
        };
        if rva == 0 {
            continue;
        }
        let Ok(token) = assembly.method_local_sig_tok(bytes, rva) else {
            continue;
        };
        if token >> 24 != 0x11 {
            continue;
        }
        let sig_row = (token & 0x00FF_FFFF) as usize;
        let Some(sig_cells) = sig_row.checked_sub(1).and_then(|i| standalones.get(i)) else {
            continue;
        };
        let Some(Cell::Blob(index)) = sig_cells.first() else {
            continue;
        };
        let Ok(blob) = assembly.blob(*index) else {
            continue;
        };
        let Ok(types) = crate::dotnet::signature::local_variables(assembly, blob) else {
            continue;
        };
        for (ordinal, ty) in types.iter().enumerate() {
            u(&mut l, 1, file_id)?;
            u(&mut l, 2, method_row as u32)?;
            u(&mut l, 3, ordinal as u32)?;
            text(&mut l, 4, ty)?;
            row(&mut l)?;
        }
    }
    Ok(())
}

fn insert_types(connection: &Connection, file_id: u32, assembly: &DotnetAssembly) -> Result<()> {
    let mut t = inserter(
        connection,
        "dotnet_types",
        &[
            "file_id",
            "type_id",
            "kind",
            "name",
            "namespace",
            "full_name",
            "flags",
            "extends",
            "method_count",
            "field_count",
        ],
    )?;
    let typedefs = assembly.table(0x02);
    let method_total = assembly.table(0x06).len();
    let field_total = assembly.table(0x04).len();
    let list_start = |cells: &[Cell], column: usize| match cells.get(column) {
        Some(Cell::Simple(_, value)) => *value as usize,
        _ => 0,
    };
    for (type_row, cells) in typedefs.iter().enumerate() {
        let (namespace, name) = assembly.typedef_name(type_row);
        let flags = match cells.first() {
            Some(Cell::U4(value)) => *value,
            _ => 0,
        };
        let extends = resolve_extends(assembly, cells.get(3));
        // MethodList/FieldList are 1-based starts; the next typedef's start
        // is the exclusive end, and the last typedef runs to the table end.
        let next = typedefs.get(type_row + 1);
        let method_end = next.map(|c| list_start(c, 5)).unwrap_or(method_total + 1);
        let field_end = next.map(|c| list_start(c, 4)).unwrap_or(field_total + 1);
        let method_count = method_end.saturating_sub(list_start(cells, 5));
        let field_count = field_end.saturating_sub(list_start(cells, 4));
        u(&mut t, 1, file_id)?;
        u(&mut t, 2, type_row as u32)?;
        text(&mut t, 3, "typedef")?;
        text(&mut t, 4, &name)?;
        text(&mut t, 5, &namespace)?;
        text(&mut t, 6, &full_name(&namespace, &name))?;
        u(&mut t, 7, flags)?;
        text(&mut t, 8, &extends)?;
        u(&mut t, 9, method_count as u32)?;
        u(&mut t, 10, field_count as u32)?;
        row(&mut t)?;
    }
    let typerefs = assembly.table(0x01);
    for (type_row, cells) in typerefs.iter().enumerate() {
        let name = string_cell(assembly, cells.get(1));
        let namespace = string_cell(assembly, cells.get(2));
        u(&mut t, 1, file_id)?;
        u(&mut t, 2, type_row as u32)?;
        text(&mut t, 3, "typeref")?;
        text(&mut t, 4, &name)?;
        text(&mut t, 5, &namespace)?;
        text(&mut t, 6, &full_name(&namespace, &name))?;
        u(&mut t, 7, 0)?;
        text(&mut t, 8, "")?;
        u(&mut t, 9, 0)?;
        u(&mut t, 10, 0)?;
        row(&mut t)?;
    }
    Ok(())
}

fn resolve_extends(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Coded(_, tag, index)) if *index > 0 => {
            let row = (*index - 1) as usize;
            match *tag {
                0 => {
                    let (namespace, name) = assembly.typedef_name(row);
                    full_name(&namespace, &name)
                }
                1 => {
                    let cells = match assembly.table(0x01).get(row) {
                        Some(cells) => cells,
                        None => return String::new(),
                    };
                    let name = string_cell(assembly, cells.get(1));
                    let namespace = string_cell(assembly, cells.get(2));
                    full_name(&namespace, &name)
                }
                2 => crate::dotnet::signature::typespec_signature(assembly, *index as usize)
                    .unwrap_or_else(|_| format!("typespec[{index}]")),
                _ => String::new(),
            }
        }
        _ => String::new(),
    }
}

fn insert_methods(
    connection: &Connection,
    file_id: u32,
    bytes: &[u8],
    assembly: &DotnetAssembly,
) -> Result<()> {
    let mut m = inserter(
        connection,
        "dotnet_methods",
        &[
            "file_id",
            "method_idx",
            "class_type_id",
            "class_name",
            "name",
            "flags",
            "rva",
            "code_size",
            "signature_hex",
            "has_body",
            "signature",
        ],
    )?;
    for (method_row, cells) in assembly.table(0x06).iter().enumerate() {
        let rva = match cells.first() {
            Some(Cell::U4(value)) => *value,
            _ => 0,
        };
        let flags = match cells.get(2) {
            Some(Cell::U2(value)) => *value as u32,
            _ => 0,
        };
        let name = string_cell(assembly, cells.get(3));
        let signature = blob_cell(assembly, cells.get(4));
        let signature_text = match cells.get(4) {
            Some(Cell::Blob(index)) => assembly
                .blob(*index)
                .ok()
                .and_then(|blob| crate::dotnet::signature::method_signature(assembly, blob).ok())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let class = assembly
            .method_owner(method_row)
            .map(|typedef| {
                let (namespace, name) = assembly.typedef_name(typedef);
                (typedef as u32, full_name(&namespace, &name))
            })
            .unwrap_or((u32::MAX, String::new()));
        let (code_size, has_body) = if rva == 0 {
            (0, 0)
        } else {
            match assembly.method_code_size(bytes, rva) {
                Ok(size) => (size as u32, 1),
                Err(_) => (0, 0),
            }
        };
        u(&mut m, 1, file_id)?;
        u(&mut m, 2, method_row as u32)?;
        u(&mut m, 3, class.0)?;
        text(&mut m, 4, &class.1)?;
        text(&mut m, 5, &name)?;
        u(&mut m, 6, flags)?;
        u(&mut m, 7, rva)?;
        u(&mut m, 8, code_size)?;
        text(&mut m, 9, &signature)?;
        u(&mut m, 10, has_body)?;
        text(&mut m, 11, &signature_text)?;
        row(&mut m)?;
    }
    Ok(())
}

fn insert_fields(connection: &Connection, file_id: u32, assembly: &DotnetAssembly) -> Result<()> {
    let mut f = inserter(
        connection,
        "dotnet_fields",
        &[
            "file_id",
            "field_idx",
            "class_type_id",
            "class_name",
            "name",
            "flags",
            "signature_hex",
            "signature",
        ],
    )?;
    for (field_row, cells) in assembly.table(0x04).iter().enumerate() {
        let flags = match cells.first() {
            Some(Cell::U2(value)) => *value as u32,
            _ => 0,
        };
        let name = string_cell(assembly, cells.get(1));
        let signature = blob_cell(assembly, cells.get(2));
        let signature_text = match cells.get(2) {
            Some(Cell::Blob(index)) => assembly
                .blob(*index)
                .ok()
                .and_then(|blob| crate::dotnet::signature::field_signature(assembly, blob).ok())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let class = assembly
            .field_owner(field_row)
            .map(|typedef| {
                let (namespace, name) = assembly.typedef_name(typedef);
                (typedef as u32, full_name(&namespace, &name))
            })
            .unwrap_or((u32::MAX, String::new()));
        u(&mut f, 1, file_id)?;
        u(&mut f, 2, field_row as u32)?;
        u(&mut f, 3, class.0)?;
        text(&mut f, 4, &class.1)?;
        text(&mut f, 5, &name)?;
        u(&mut f, 6, flags)?;
        text(&mut f, 7, &signature)?;
        text(&mut f, 8, &signature_text)?;
        row(&mut f)?;
    }
    Ok(())
}

fn insert_params(connection: &Connection, file_id: u32, assembly: &DotnetAssembly) -> Result<()> {
    let mut p = inserter(
        connection,
        "dotnet_method_params",
        &["file_id", "method_idx", "sequence", "name", "flags"],
    )?;
    let methods = assembly.table(0x06);
    for (param_row, cells) in assembly.table(0x08).iter().enumerate() {
        // Param rows are grouped per method by ParamList ranges; the columns
        // are Flags, Sequence, Name.
        let flags = match cells.first() {
            Some(Cell::U2(value)) => *value as u32,
            _ => 0,
        };
        let sequence = match cells.get(1) {
            Some(Cell::U2(value)) => *value as u32,
            _ => 0,
        };
        let name = string_cell(assembly, cells.get(2));
        let method_idx = owning_method(methods, param_row);
        u(&mut p, 1, file_id)?;
        u(&mut p, 2, method_idx)?;
        u(&mut p, 3, sequence)?;
        text(&mut p, 4, &name)?;
        u(&mut p, 5, flags)?;
        row(&mut p)?;
    }
    Ok(())
}

fn owning_method(methods: &[Vec<Cell>], param_row: usize) -> u32 {
    // ParamList of each method is a 1-based start into the Param table.
    let target = param_row as u32 + 1;
    let (mut low, mut high) = (0usize, methods.len());
    while low < high {
        let mid = (low + high) / 2;
        let start = match methods[mid].get(5) {
            Some(Cell::Simple(_, value)) => *value,
            _ => 0,
        };
        if start <= target {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low.saturating_sub(1) as u32
}

fn insert_member_refs(
    connection: &Connection,
    file_id: u32,
    assembly: &DotnetAssembly,
) -> Result<()> {
    let mut r = inserter(
        connection,
        "dotnet_member_refs",
        &[
            "file_id",
            "memberref_idx",
            "class_display",
            "name",
            "signature_hex",
            "signature",
        ],
    )?;
    for (memberref_row, cells) in assembly.table(0x0A).iter().enumerate() {
        let class = resolve_coded_display(assembly, cells.first());
        let name = string_cell(assembly, cells.get(1));
        let signature = blob_cell(assembly, cells.get(2));
        let signature_text = match cells.get(2) {
            Some(Cell::Blob(index)) => assembly
                .blob(*index)
                .ok()
                .and_then(|blob| crate::dotnet::signature::memberref_signature(assembly, blob).ok())
                .unwrap_or_default(),
            _ => String::new(),
        };
        u(&mut r, 1, file_id)?;
        u(&mut r, 2, memberref_row as u32)?;
        text(&mut r, 3, &class)?;
        text(&mut r, 4, &name)?;
        text(&mut r, 5, &signature)?;
        text(&mut r, 6, &signature_text)?;
        row(&mut r)?;
    }
    Ok(())
}

fn resolve_coded_display(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Coded(_, tag, index)) if *index > 0 => {
            let row = (*index - 1) as usize;
            match *tag {
                0 => {
                    let (namespace, name) = assembly.typedef_name(row);
                    full_name(&namespace, &name)
                }
                1 => {
                    let cells = match assembly.table(0x01).get(row) {
                        Some(cells) => cells,
                        None => return "?".to_string(),
                    };
                    let name = string_cell(assembly, cells.get(1));
                    let namespace = string_cell(assembly, cells.get(2));
                    full_name(&namespace, &name)
                }
                2 => {
                    let cells = match assembly.table(0x1A).get(row) {
                        Some(cells) => cells,
                        None => return "?".to_string(),
                    };
                    format!("[module: {}]", string_cell(assembly, cells.first()))
                }
                _ => format!("coded{tag}[{index}]"),
            }
        }
        _ => "?".to_string(),
    }
}

fn string_cell(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Str(index)) => assembly.string(*index).unwrap_or_default().to_string(),
        _ => String::new(),
    }
}

fn blob_cell(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Blob(index)) => match assembly.blob(*index) {
            Ok(bytes) => bytes.iter().map(|b| format!("{b:02X}")).collect(),
            Err(_) => String::new(),
        },
        _ => String::new(),
    }
}

fn full_name(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}.{name}")
    }
}

/// Find a method by name: "Type.Method", "Namespace.Type.Method", or a bare
/// unique "Method". Returns the 0-based Method row.
pub fn find_method(assembly: &DotnetAssembly, name: &str) -> Result<usize> {
    let methods = assembly.table(0x06);
    let (want_type, want_method) = match name.rsplit_once('.') {
        Some((type_name, method_name)) => (Some(type_name), method_name),
        None => (None, name),
    };
    let mut matches = Vec::new();
    for (row, cells) in methods.iter().enumerate() {
        let method_name = string_cell(assembly, cells.get(3));
        if method_name != want_method {
            continue;
        }
        if let Some(want_type) = want_type {
            let owner = assembly.method_owner(row).map(|typedef| {
                let (namespace, type_name) = assembly.typedef_name(typedef);
                full_name(&namespace, &type_name)
            });
            let owner_matches = owner.as_deref().is_some_and(|owner| {
                owner == want_type || owner.ends_with(&format!(".{want_type}"))
            });
            if !owner_matches {
                continue;
            }
        }
        matches.push(row);
    }
    match matches.len() {
        1 => Ok(matches[0]),
        0 => err(format!(".NET method not found: {name}")),
        count => err(format!(
            ".NET method '{name}' is ambiguous ({count} matches); qualify it as Type.Method"
        )),
    }
}

/// Build a persistent cache by streaming rows straight into the output file
/// — the .NET counterpart of the DEX/ELF/Mach-O cache path.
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
    crate::unified::create_views(&connection, crate::dataset::Format::Dotnet)?;
    let result = (|| -> Result<()> {
        for (file_id, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path)?;
            let assembly = DotnetAssembly::parse(&bytes)
                .map_err(|e| QuarryError(format!("{}: {e}", path.display())))?;
            insert_assembly(
                &connection,
                file_id as u32,
                path,
                &bytes,
                &assembly,
                options,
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
    if crate::dataset::table_wanted(options, "dotnet_methods") {
        connection.execute(
            "CREATE INDEX idx_dotnet_methods_class ON dotnet_methods(file_id,class_type_id)",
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
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal.dll");
        let dir = std::env::temp_dir().join(format!("quarry-dotnet-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "dotnet_methods",
            "dotnet_method_calls",
            "dotnet_user_strings",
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
