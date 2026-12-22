//! JVM relational schema and .class/JAR dataset loader.

pub mod javap;
pub mod parser;

use crate::error::{QuarryError, Result, err};
use crate::jvm::parser::{ClassFile, CpEntry, JvmInstruction, JvmMethod, primitive_array_type};
use crate::shared::archive::{JvmInput, read_jvm_inputs};
use crate::shared::database::Database;
use crate::shared::sqlite::{Connection, Statement, inserter};
use crate::shared::table::TableSpec;
use crate::shared::vtab::{optional_f64, optional_i64, optional_text, optional_u, row, text, u};
use std::path::{Path, PathBuf};

pub const JVM_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "jvm_files",
        columns: "file_id UInt32,source_path Utf8,entry_name Utf8,major_version UInt32,minor_version UInt32,constant_pool_count UInt32,access_flags UInt32,this_class UInt32,super_class UInt32",
    },
    TableSpec {
        name: "jvm_constant_pool",
        columns: "file_id UInt32,cp_idx UInt32,tag UInt32,tag_name Utf8,value Utf8,class_index UInt32,name_and_type_index UInt32,name_index UInt32,descriptor_index UInt32,reference_index UInt32,long_value Int64,double_value Float64",
    },
    TableSpec {
        name: "jvm_classes",
        columns: "file_id UInt32,class_idx UInt32,descriptor Utf8,access_flags UInt32,superclass_descriptor Utf8,interface_count UInt32,source_file Utf8",
    },
    TableSpec {
        name: "jvm_interfaces",
        columns: "file_id UInt32,class_idx UInt32,ordinal UInt32,interface_cp_idx UInt32,descriptor Utf8",
    },
    TableSpec {
        name: "jvm_fields",
        columns: "file_id UInt32,class_idx UInt32,class_descriptor Utf8,field_idx UInt32,field_name Utf8,field_descriptor Utf8,access_flags UInt32",
    },
    TableSpec {
        name: "jvm_methods",
        columns: "file_id UInt32,class_idx UInt32,class_descriptor Utf8,method_idx UInt32,name Utf8,descriptor Utf8,full_descriptor Utf8,access_flags UInt32,max_stack UInt32,max_locals UInt32,code_length UInt32,opcode_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "jvm_strings",
        columns: "file_id UInt32,cp_idx UInt32,value Utf8",
    },
    TableSpec {
        name: "jvm_method_strings",
        columns: "method Utf8,method_class Utf8,method_name Utf8,value Utf8,file_id UInt32,class_idx UInt32,method_idx UInt32,string_cp_idx UInt32",
    },
    TableSpec {
        name: "jvm_method_calls",
        columns: "method Utf8,method_class Utf8,method_name Utf8,callee Utf8,callee_class Utf8,callee_name Utf8,file_id UInt32,class_idx UInt32,method_idx UInt32,callee_cp_idx UInt32",
    },
    TableSpec {
        name: "jvm_method_field_accesses",
        columns: "method Utf8,method_class Utf8,method_name Utf8,field Utf8,field_class Utf8,field_name Utf8,field_type Utf8,using_type Utf8,file_id UInt32,class_idx UInt32,method_idx UInt32,field_cp_idx UInt32",
    },
    TableSpec {
        name: "jvm_method_used_types",
        columns: "method Utf8,method_class Utf8,method_name Utf8,type_descriptor Utf8,type_name Utf8,file_id UInt32,class_idx UInt32,method_idx UInt32,type_cp_idx UInt32",
    },
    TableSpec {
        name: "jvm_method_refs",
        columns: "file_id UInt32,class_idx UInt32,method_idx UInt32,index_kind Utf8,cp_idx UInt32,using_type Utf8",
    },
    TableSpec {
        name: "jvm_method_numbers",
        columns: "file_id UInt32,class_idx UInt32,method_idx UInt32,opcode UInt32,number_type Utf8,long_value Int64,double_value Float64",
    },
    TableSpec {
        name: "jvm_method_opcodes",
        columns: "file_id UInt32,class_idx UInt32,method_idx UInt32,opcode_count UInt32,opcode_hex Utf8",
    },
    TableSpec {
        name: "jvm_code_items",
        columns: "file_id UInt32,class_idx UInt32,method_idx UInt32,max_stack UInt32,max_locals UInt32,code_length UInt32,exception_count UInt32",
    },
];

pub fn open_dataset(paths: &[PathBuf], options: crate::dataset::LoadOptions) -> Result<Database> {
    let connection = Connection::memory()?;
    create_schema(&connection)?;
    connection.configure_bulk_load()?;
    let inputs = read_jvm_inputs(paths)?;
    connection.execute("BEGIN IMMEDIATE")?;
    let result = (|| {
        let retained = build_into(&connection, &inputs, &options, options.retain_code)?;
        connection.execute("COMMIT")?;
        Ok(retained)
    })();
    let retained = match result {
        Ok(retained) => retained,
        Err(error) => {
            let _ = connection.execute("ROLLBACK");
            return Err(error);
        }
    };
    create_indexes(&connection, &options)?;
    Ok(Database {
        connection,
        path: None,
        android: None,
        jvm: Some(retained),
        android_source: None,
        jvm_source: Some(inputs),
        wasm: None,
        spirv: None,
        python: None,
        dotnet: None,
        dotnet_source: None,
    })
}

/// Parse the inputs and insert every class row, in chunks of 512. Returns
/// the parsed classes when `retain` asks (the eager loader keeps them for
/// `decode`); the cache path streams with nothing retained.
fn build_into(
    connection: &Connection,
    inputs: &[JvmInput],
    options: &crate::dataset::LoadOptions,
    retain: bool,
) -> Result<Vec<ClassFile>> {
    let timing = std::env::var_os("QUARRY_TIMING").is_some();
    let mut parse_time = std::time::Duration::ZERO;
    let mut insert_time = std::time::Duration::ZERO;
    let mut retained = Vec::new();
    let mut cache = StatementCache::new(connection);
    for (chunk_index, chunk) in inputs.chunks(512).enumerate() {
        let parse_started = std::time::Instant::now();
        let parsed = crate::shared::parallel::try_map(chunk, |input| {
            ClassFile::parse_with_code(&input.bytes, options.prepare_code).map_err(|e| {
                QuarryError(format!("{}!{}: {e}", input.source_path, input.entry_name))
            })
        })?;
        parse_time += parse_started.elapsed();
        let insert_started = std::time::Instant::now();
        for (offset, (input, class)) in chunk.iter().zip(parsed.iter()).enumerate() {
            insert_class(
                &mut cache,
                (chunk_index * 512 + offset) as u32,
                input,
                class,
                options,
            )?;
        }
        insert_time += insert_started.elapsed();
        if retain {
            retained.extend(parsed);
        }
    }
    if timing {
        eprintln!(
            "jvm timing: parse={:.3}s insert={:.3}s",
            parse_time.as_secs_f64(),
            insert_time.as_secs_f64(),
        );
    }
    Ok(retained)
}

// Indexes pay for themselves only when their table is queried.
fn create_indexes(connection: &Connection, options: &crate::dataset::LoadOptions) -> Result<()> {
    for (sql, table) in [
        (
            "CREATE INDEX idx_jvm_methods_full ON jvm_methods(full_descriptor)",
            "jvm_methods",
        ),
        (
            "CREATE INDEX idx_jvm_calls_callee ON jvm_method_calls(callee)",
            "jvm_method_calls",
        ),
        (
            "CREATE INDEX idx_jvm_strings_value ON jvm_method_strings(value)",
            "jvm_method_strings",
        ),
        (
            "CREATE INDEX idx_jvm_cp_value ON jvm_constant_pool(value)",
            "jvm_constant_pool",
        ),
    ] {
        if crate::dataset::table_wanted(options, table) {
            connection.execute(sql)?;
        }
    }
    Ok(())
}

/// Build a persistent cache by streaming rows straight into the output file
/// — the JVM counterpart of the DEX/ELF/Mach-O cache path. Peak memory stays
/// at parse size instead of in-memory tables plus a copy pass.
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
    crate::unified::create_views(&connection, crate::dataset::Format::Jvm)?;
    let result = (|| -> Result<()> {
        let inputs = read_jvm_inputs(paths)?;
        build_into(&connection, &inputs, options, false)?;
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

fn create_schema(connection: &Connection) -> Result<()> {
    for table in JVM_TABLES {
        let columns = table
            .columns
            .split(',')
            .map(|column| {
                let (name, data_type) = column.rsplit_once(' ').expect("JVM schema column");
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

/// Prepared statements, memoized per table. Preparing an INSERT per class
/// or per method dominated the build — a large jar carries hundreds of
/// thousands of them; one statement per table, reset after every row, does
/// the same work the vector loaders do. Each statement lives in its own
/// field so callers can hold several at once — one method body writes to
/// six tables per instruction.
struct StatementCache<'a> {
    connection: &'a Connection,
    files: Option<Statement>,
    constant_pool: Option<Statement>,
    classes: Option<Statement>,
    interfaces: Option<Statement>,
    fields: Option<Statement>,
    methods: Option<Statement>,
    strings: Option<Statement>,
    method_strings: Option<Statement>,
    method_calls: Option<Statement>,
    method_field_accesses: Option<Statement>,
    method_used_types: Option<Statement>,
    method_refs: Option<Statement>,
    method_numbers: Option<Statement>,
    method_opcodes: Option<Statement>,
    code_items: Option<Statement>,
}

impl<'a> StatementCache<'a> {
    fn new(connection: &'a Connection) -> Self {
        Self {
            connection,
            files: None,
            constant_pool: None,
            classes: None,
            interfaces: None,
            fields: None,
            methods: None,
            strings: None,
            method_strings: None,
            method_calls: None,
            method_field_accesses: None,
            method_used_types: None,
            method_refs: None,
            method_numbers: None,
            method_opcodes: None,
            code_items: None,
        }
    }
}

/// Prepare the slot's INSERT on first use; later calls hand back the
/// prepared statement. A free function, not a method, so the borrow is
/// limited to the one field the caller holds — several slots stay alive
/// side by side inside `insert_method`.
fn slot<'s>(
    connection: &Connection,
    prepared: &'s mut Option<Statement>,
    table: &'static str,
    columns: &[&str],
) -> Result<&'s mut Statement> {
    if prepared.is_none() {
        *prepared = Some(inserter(connection, table, columns)?);
    }
    Ok(prepared.as_mut().expect("statement was just prepared"))
}

fn insert_class(
    cache: &mut StatementCache,
    file_id: u32,
    input: &JvmInput,
    class: &ClassFile,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let class_descriptor = class.this_descriptor()?;
    let superclass = if class.super_class == 0 {
        None
    } else {
        Some(class.class_descriptor(class.super_class)?)
    };
    let method_descriptors = class
        .methods
        .iter()
        .map(|method| {
            class.method_descriptor(class.this_class, method.name_index, method.descriptor_index)
        })
        .collect::<Result<Vec<_>>>()?;
    let field_descriptors = class
        .fields
        .iter()
        .map(|field| {
            class.field_descriptor(class.this_class, field.name_index, field.descriptor_index)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut f = slot(
        cache.connection,
        &mut cache.files,
        "jvm_files",
        &[
            "file_id",
            "source_path",
            "entry_name",
            "major_version",
            "minor_version",
            "constant_pool_count",
            "access_flags",
            "this_class",
            "super_class",
        ],
    )?;
    u(&mut f, 1, file_id)?;
    text(&mut f, 2, &input.source_path)?;
    text(&mut f, 3, &input.entry_name)?;
    u(&mut f, 4, class.major as u32)?;
    u(&mut f, 5, class.minor as u32)?;
    u(&mut f, 6, class.constant_pool.len() as u32)?;
    u(&mut f, 7, class.access_flags as u32)?;
    u(&mut f, 8, class.this_class as u32)?;
    u(&mut f, 9, class.super_class as u32)?;
    row(&mut f)?;

    if options.include_constant_pool {
        insert_constant_pool(cache, file_id, class)?;
    }
    let mut c = slot(
        cache.connection,
        &mut cache.classes,
        "jvm_classes",
        &[
            "file_id",
            "class_idx",
            "descriptor",
            "access_flags",
            "superclass_descriptor",
            "interface_count",
            "source_file",
        ],
    )?;
    u(&mut c, 1, file_id)?;
    u(&mut c, 2, class.this_class as u32)?;
    text(&mut c, 3, &class_descriptor)?;
    u(&mut c, 4, class.access_flags as u32)?;
    optional_text(&mut c, 5, superclass.as_deref())?;
    u(&mut c, 6, class.interfaces.len() as u32)?;
    optional_text(&mut c, 7, class.source_file.as_deref())?;
    row(&mut c)?;

    let mut ci = slot(
        cache.connection,
        &mut cache.interfaces,
        "jvm_interfaces",
        &[
            "file_id",
            "class_idx",
            "ordinal",
            "interface_cp_idx",
            "descriptor",
        ],
    )?;
    for (ordinal, interface) in class.interfaces.iter().enumerate() {
        u(&mut ci, 1, file_id)?;
        u(&mut ci, 2, class.this_class as u32)?;
        u(&mut ci, 3, ordinal as u32)?;
        u(&mut ci, 4, *interface as u32)?;
        text(&mut ci, 5, &class.class_descriptor(*interface)?)?;
        row(&mut ci)?;
    }

    let mut jf = slot(
        cache.connection,
        &mut cache.fields,
        "jvm_fields",
        &[
            "file_id",
            "class_idx",
            "class_descriptor",
            "field_idx",
            "field_name",
            "field_descriptor",
            "access_flags",
        ],
    )?;
    for (index, field) in class.fields.iter().enumerate() {
        u(&mut jf, 1, file_id)?;
        u(&mut jf, 2, class.this_class as u32)?;
        text(&mut jf, 3, &class_descriptor)?;
        u(&mut jf, 4, index as u32)?;
        text(&mut jf, 5, class.utf8(field.name_index)?)?;
        text(&mut jf, 6, &field_descriptors[index])?;
        u(&mut jf, 7, field.access_flags as u32)?;
        row(&mut jf)?;
    }

    let mut strings = slot(
        cache.connection,
        &mut cache.strings,
        "jvm_strings",
        &["file_id", "cp_idx", "value"],
    )?;
    for (index, entry) in class.constant_pool.iter().enumerate() {
        if let CpEntry::StringRef(_) = entry {
            u(&mut strings, 1, file_id)?;
            u(&mut strings, 2, index as u32)?;
            text(&mut strings, 3, class.string_constant(index as u16)?)?;
            row(&mut strings)?;
        }
    }

    for (method_idx, method) in class.methods.iter().enumerate() {
        insert_method(
            cache,
            file_id,
            class,
            method_idx,
            method,
            &class_descriptor,
            &method_descriptors[method_idx],
            options,
        )?;
    }
    Ok(())
}

fn insert_constant_pool(cache: &mut StatementCache, file_id: u32, class: &ClassFile) -> Result<()> {
    let mut s = slot(
        cache.connection,
        &mut cache.constant_pool,
        "jvm_constant_pool",
        &[
            "file_id",
            "cp_idx",
            "tag",
            "tag_name",
            "value",
            "class_index",
            "name_and_type_index",
            "name_index",
            "descriptor_index",
            "reference_index",
            "long_value",
            "double_value",
        ],
    )?;
    for (index, entry) in class.constant_pool.iter().enumerate() {
        if matches!(entry, CpEntry::Empty) {
            continue;
        }
        let mut value = String::new();
        let mut class_index = None;
        let mut nat_index = None;
        let mut name_index = None;
        let mut descriptor_index = None;
        let mut reference_index = None;
        let mut long_value = None;
        let mut double_value = None;
        match entry {
            CpEntry::Utf8(text_value) => value = text_value.clone(),
            CpEntry::Integer(number) => {
                value = number.to_string();
                long_value = Some(*number as i64);
                double_value = Some(*number as f64);
            }
            CpEntry::Float(number) => {
                value = number.to_string();
                long_value = Some(number.to_bits() as i64);
                double_value = Some(*number as f64);
            }
            CpEntry::Long(number) => {
                value = number.to_string();
                long_value = Some(*number);
                double_value = Some(*number as f64);
            }
            CpEntry::Double(number) => {
                value = number.to_string();
                long_value = Some(number.to_bits() as i64);
                double_value = Some(*number);
            }
            CpEntry::Class(name) => {
                value = class.utf8(*name)?.into();
                class_index = Some(index as u32);
                name_index = Some(*name as u32);
            }
            CpEntry::StringRef(name) => {
                value = class.utf8(*name)?.into();
                reference_index = Some(*name as u32);
            }
            CpEntry::MemberRef {
                class_index: owner,
                name_and_type_index,
                ..
            } => {
                let (class_name, name, descriptor) = class.member(index as u16)?;
                value = format!("{class_name}->{name}:{descriptor}");
                class_index = Some(*owner as u32);
                nat_index = Some(*name_and_type_index as u32);
                reference_index = Some(index as u32);
            }
            CpEntry::NameAndType {
                name_index: name,
                descriptor_index: descriptor,
            } => {
                value = format!("{}:{}", class.utf8(*name)?, class.utf8(*descriptor)?);
                nat_index = Some(index as u32);
                name_index = Some(*name as u32);
                descriptor_index = Some(*descriptor as u32);
            }
            CpEntry::MethodHandle {
                kind,
                reference_index: reference,
            } => {
                value = format!("kind={kind}");
                reference_index = Some(*reference as u32);
            }
            CpEntry::MethodType(descriptor) => {
                value = class.utf8(*descriptor)?.into();
                descriptor_index = Some(*descriptor as u32);
            }
            CpEntry::Dynamic {
                bootstrap_index,
                name_and_type_index,
                ..
            } => {
                let (_, name, descriptor) = class.member(index as u16)?;
                value = format!("bootstrap={bootstrap_index} {name}:{descriptor}");
                nat_index = Some(*name_and_type_index as u32);
                reference_index = Some(index as u32);
            }
            CpEntry::Module(name) | CpEntry::Package(name) => {
                value = class.utf8(*name)?.into();
                name_index = Some(*name as u32);
            }
            CpEntry::Empty => {}
        }
        u(&mut s, 1, file_id)?;
        u(&mut s, 2, index as u32)?;
        u(&mut s, 3, entry.tag() as u32)?;
        text(&mut s, 4, entry.tag_name())?;
        text(&mut s, 5, &value)?;
        optional_u(&mut s, 6, class_index)?;
        optional_u(&mut s, 7, nat_index)?;
        optional_u(&mut s, 8, name_index)?;
        optional_u(&mut s, 9, descriptor_index)?;
        optional_u(&mut s, 10, reference_index)?;
        optional_i64(&mut s, 11, long_value)?;
        optional_f64(&mut s, 12, double_value)?;
        row(&mut s)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_method(
    cache: &mut StatementCache,
    file_id: u32,
    class: &ClassFile,
    method_idx: usize,
    method: &JvmMethod,
    class_descriptor: &str,
    full_descriptor: &str,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    let name = class.utf8(method.name_index)?;
    let descriptor = class.utf8(method.descriptor_index)?;
    let (opcode_count, opcode_hex) = if options.include_opcode_hex {
        crate::jvm::parser::opcode_summary(method.code.as_ref())
    } else {
        (
            method
                .code
                .as_ref()
                .map_or(0, |code| code.instructions.len() as u32),
            String::new(),
        )
    };
    let mut m = slot(
        cache.connection,
        &mut cache.methods,
        "jvm_methods",
        &[
            "file_id",
            "class_idx",
            "class_descriptor",
            "method_idx",
            "name",
            "descriptor",
            "full_descriptor",
            "access_flags",
            "max_stack",
            "max_locals",
            "code_length",
            "opcode_count",
            "opcode_hex",
        ],
    )?;
    u(&mut m, 1, file_id)?;
    u(&mut m, 2, class.this_class as u32)?;
    text(&mut m, 3, class_descriptor)?;
    u(&mut m, 4, method_idx as u32)?;
    text(&mut m, 5, name)?;
    text(&mut m, 6, descriptor)?;
    text(&mut m, 7, full_descriptor)?;
    u(&mut m, 8, method.access_flags as u32)?;
    if let Some(code) = &method.code {
        u(&mut m, 9, code.max_stack as u32)?;
        u(&mut m, 10, code.max_locals as u32)?;
        u(&mut m, 11, code.bytes.len() as u32)?;
        u(&mut m, 12, opcode_count)?;
        text(&mut m, 13, &opcode_hex)?;
    } else {
        for column in 9..=11 {
            m.bind_null(column)?;
        }
        u(&mut m, 12, 0)?;
        text(&mut m, 13, "")?;
    }
    row(&mut m)?;

    let mut o = slot(
        cache.connection,
        &mut cache.method_opcodes,
        "jvm_method_opcodes",
        &[
            "file_id",
            "class_idx",
            "method_idx",
            "opcode_count",
            "opcode_hex",
        ],
    )?;
    u(&mut o, 1, file_id)?;
    u(&mut o, 2, class.this_class as u32)?;
    u(&mut o, 3, method_idx as u32)?;
    if method.code.is_some() {
        u(&mut o, 4, opcode_count)?;
        text(&mut o, 5, &opcode_hex)?;
    } else {
        o.bind_null(4)?;
        o.bind_null(5)?;
    }
    row(&mut o)?;

    let Some(code) = &method.code else {
        return Ok(());
    };
    let mut ci = slot(
        cache.connection,
        &mut cache.code_items,
        "jvm_code_items",
        &[
            "file_id",
            "class_idx",
            "method_idx",
            "max_stack",
            "max_locals",
            "code_length",
            "exception_count",
        ],
    )?;
    u(&mut ci, 1, file_id)?;
    u(&mut ci, 2, class.this_class as u32)?;
    u(&mut ci, 3, method_idx as u32)?;
    u(&mut ci, 4, code.max_stack as u32)?;
    u(&mut ci, 5, code.max_locals as u32)?;
    u(&mut ci, 6, code.bytes.len() as u32)?;
    u(&mut ci, 7, code.exception_count as u32)?;
    row(&mut ci)?;

    let strings = slot(
        cache.connection,
        &mut cache.method_strings,
        "jvm_method_strings",
        &[
            "method",
            "method_class",
            "method_name",
            "value",
            "file_id",
            "class_idx",
            "method_idx",
            "string_cp_idx",
        ],
    )?;
    let calls = slot(
        cache.connection,
        &mut cache.method_calls,
        "jvm_method_calls",
        &[
            "method",
            "method_class",
            "method_name",
            "callee",
            "callee_class",
            "callee_name",
            "file_id",
            "class_idx",
            "method_idx",
            "callee_cp_idx",
        ],
    )?;
    let fields = slot(
        cache.connection,
        &mut cache.method_field_accesses,
        "jvm_method_field_accesses",
        &[
            "method",
            "method_class",
            "method_name",
            "field",
            "field_class",
            "field_name",
            "field_type",
            "using_type",
            "file_id",
            "class_idx",
            "method_idx",
            "field_cp_idx",
        ],
    )?;
    let types = slot(
        cache.connection,
        &mut cache.method_used_types,
        "jvm_method_used_types",
        &[
            "method",
            "method_class",
            "method_name",
            "type_descriptor",
            "type_name",
            "file_id",
            "class_idx",
            "method_idx",
            "type_cp_idx",
        ],
    )?;
    let refs = slot(
        cache.connection,
        &mut cache.method_refs,
        "jvm_method_refs",
        &[
            "file_id",
            "class_idx",
            "method_idx",
            "index_kind",
            "cp_idx",
            "using_type",
        ],
    )?;
    let numbers = slot(
        cache.connection,
        &mut cache.method_numbers,
        "jvm_method_numbers",
        &[
            "file_id",
            "class_idx",
            "method_idx",
            "opcode",
            "number_type",
            "long_value",
            "double_value",
        ],
    )?;
    for instruction in &code.instructions {
        insert_instruction(
            class,
            file_id,
            method_idx,
            class_descriptor,
            full_descriptor,
            name,
            instruction,
            strings,
            calls,
            fields,
            types,
            refs,
            numbers,
            options,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_instruction(
    class: &ClassFile,
    file_id: u32,
    method_idx: usize,
    class_descriptor: &str,
    full_descriptor: &str,
    method_name: &str,
    instruction: &JvmInstruction,
    strings: &mut Statement,
    calls: &mut Statement,
    fields: &mut Statement,
    types: &mut Statement,
    refs: &mut Statement,
    numbers: &mut Statement,
    options: &crate::dataset::LoadOptions,
) -> Result<()> {
    for reference in &instruction.references {
        let cp_idx = reference.cp_idx;
        let kind = match reference.kind {
            "constant" => match class.cp(cp_idx)? {
                CpEntry::StringRef(_) => "string",
                CpEntry::Class(_) => "type",
                CpEntry::MethodType(_) => "proto",
                CpEntry::MethodHandle { .. } => "method_handle",
                CpEntry::Dynamic { .. } => "dynamic",
                CpEntry::Integer(_) | CpEntry::Float(_) | CpEntry::Long(_) | CpEntry::Double(_) => {
                    "number"
                }
                _ => "constant",
            },
            other => other,
        };
        if options.include_method_refs {
            u(refs, 1, file_id)?;
            u(refs, 2, class.this_class as u32)?;
            u(refs, 3, method_idx as u32)?;
            text(refs, 4, kind)?;
            u(refs, 5, cp_idx as u32)?;
            optional_text(refs, 6, reference.using_type)?;
            row(refs)?;
        }
        match kind {
            "string" => {
                text(strings, 1, full_descriptor)?;
                text(strings, 2, class_descriptor)?;
                text(strings, 3, method_name)?;
                text(strings, 4, class.string_constant(cp_idx)?)?;
                u(strings, 5, file_id)?;
                u(strings, 6, class.this_class as u32)?;
                u(strings, 7, method_idx as u32)?;
                u(strings, 8, cp_idx as u32)?;
                row(strings)?;
            }
            "method" | "dynamic" => {
                let (callee_class, callee_name, descriptor) = class.member(cp_idx)?;
                text(calls, 1, full_descriptor)?;
                text(calls, 2, class_descriptor)?;
                text(calls, 3, method_name)?;
                text(
                    calls,
                    4,
                    &format!("{callee_class}->{callee_name}{descriptor}"),
                )?;
                text(calls, 5, &callee_class)?;
                text(calls, 6, &callee_name)?;
                u(calls, 7, file_id)?;
                u(calls, 8, class.this_class as u32)?;
                u(calls, 9, method_idx as u32)?;
                u(calls, 10, cp_idx as u32)?;
                row(calls)?;
            }
            "field" => {
                let (field_class, field_name, field_type) = class.member(cp_idx)?;
                text(fields, 1, full_descriptor)?;
                text(fields, 2, class_descriptor)?;
                text(fields, 3, method_name)?;
                text(
                    fields,
                    4,
                    &format!("{field_class}->{field_name}:{field_type}"),
                )?;
                text(fields, 5, &field_class)?;
                text(fields, 6, &field_name)?;
                text(fields, 7, &field_type)?;
                optional_text(fields, 8, reference.using_type)?;
                u(fields, 9, file_id)?;
                u(fields, 10, class.this_class as u32)?;
                u(fields, 11, method_idx as u32)?;
                u(fields, 12, cp_idx as u32)?;
                row(fields)?;
            }
            "type" | "primitive_type" => {
                let descriptor = if kind == "type" {
                    class.class_descriptor(cp_idx)?
                } else {
                    format!("[{}", primitive_array_type(cp_idx))
                };
                text(types, 1, full_descriptor)?;
                text(types, 2, class_descriptor)?;
                text(types, 3, method_name)?;
                text(types, 4, &descriptor)?;
                text(types, 5, &java_name(&descriptor))?;
                u(types, 6, file_id)?;
                u(types, 7, class.this_class as u32)?;
                u(types, 8, method_idx as u32)?;
                u(types, 9, cp_idx as u32)?;
                row(types)?;
            }
            "number" => {
                let (number_kind, long, double) = match class.cp(cp_idx)? {
                    CpEntry::Integer(value) => ("int", *value as i64, Some(*value as f64)),
                    CpEntry::Float(value) => ("float", value.to_bits() as i64, Some(*value as f64)),
                    CpEntry::Long(value) => ("long", *value, Some(*value as f64)),
                    CpEntry::Double(value) => ("double", value.to_bits() as i64, Some(*value)),
                    _ => unreachable!(),
                };
                insert_number(
                    numbers,
                    file_id,
                    class.this_class as u32,
                    method_idx,
                    instruction.opcode,
                    number_kind,
                    long,
                    double,
                )?;
            }
            _ => {}
        }
    }
    if options.include_method_numbers {
        if let Some(number) = &instruction.number {
            insert_number(
                numbers,
                file_id,
                class.this_class as u32,
                method_idx,
                instruction.opcode,
                number.kind,
                number.long_value,
                number.double_value,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_number(
    statement: &mut Statement,
    file_id: u32,
    class_idx: u32,
    method_idx: usize,
    opcode: u8,
    kind: &str,
    long: i64,
    double: Option<f64>,
) -> Result<()> {
    u(statement, 1, file_id)?;
    u(statement, 2, class_idx)?;
    u(statement, 3, method_idx as u32)?;
    u(statement, 4, opcode as u32)?;
    text(statement, 5, kind)?;
    statement.bind_i64(6, long)?;
    optional_f64(statement, 7, double)?;
    row(statement)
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
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/example.jar");
        let dir = std::env::temp_dir().join(format!("quarry-jvm-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("cache.sqlite");
        let options = crate::dataset::LoadOptions::full();
        build_cache(std::slice::from_ref(&path), &out, &options).unwrap();
        let cached = Connection::open(&out, true).unwrap();
        let eager = open_dataset(std::slice::from_ref(&path), options).unwrap();
        for table in [
            "jvm_classes",
            "jvm_methods",
            "jvm_fields",
            "jvm_method_calls",
            "jvm_constant_pool",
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
