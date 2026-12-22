//! Unified cross-format views: `v_units`, `v_members`, `v_calls`.
//!
//! Every dataset exposes the same three view schemas regardless of format,
//! so an agent writes one query pattern per concept and reuses it across
//! DEX, JVM, WebAssembly, SPIR-V, CPython, .NET, ELF, and Mach-O datasets.
//! Each dataset is single-format, so the views are created from that
//! format's tables.
//!
//! Common columns:
//! - `v_units(format, id, name, parent, flags)` — type-like containers
//!   (classes, entry points, code objects, typedefs).
//! - `v_members(format, id, unit_id, name, kind, size, flags, signature)` —
//!   callables and fields; `unit_id` joins to `v_units.id` where the format
//!   has owning units.
//! - `v_calls(format, caller, callee, kind)` — reference edges. Every format
//!   contributes its resolved call edges (caller → callee); `.NET` uses the
//!   IL-level `dotnet_method_calls` table.

use crate::dataset::Format;
use crate::error::Result;
use crate::shared::sqlite::Connection;

const UNITS_DEX: &str = "CREATE VIEW v_units AS \
     SELECT 'dex' AS format, class_idx AS id, descriptor AS name, \
            superclass_descriptor AS parent, access_flags AS flags \
     FROM classes";
const MEMBERS_DEX: &str = "CREATE VIEW v_members AS \
     SELECT 'dex' AS format, method_idx AS id, class_idx AS unit_id, name, \
            'method' AS kind, opcode_count AS size, access_flags AS flags, \
            descriptor AS signature \
     FROM methods \
     UNION ALL \
     SELECT 'dex', field_idx, class_idx, name, \
            'field', NULL, NULL, descriptor \
     FROM fields";
const CALLS_DEX: &str = "CREATE VIEW v_calls AS \
     SELECT 'dex' AS format, method AS caller, callee, 'call' AS kind \
     FROM method_calls \
     UNION ALL \
     SELECT 'dex', method, field, 'field_access' \
     FROM method_field_accesses";

const UNITS_JVM: &str = "CREATE VIEW v_units AS \
     SELECT 'jvm' AS format, class_idx AS id, descriptor AS name, \
            superclass_descriptor AS parent, access_flags AS flags \
     FROM jvm_classes";
const MEMBERS_JVM: &str = "CREATE VIEW v_members AS \
     SELECT 'jvm' AS format, method_idx AS id, class_idx AS unit_id, name, \
            'method' AS kind, opcode_count AS size, access_flags AS flags, \
            full_descriptor AS signature \
     FROM jvm_methods \
     UNION ALL \
     SELECT 'jvm', field_idx, class_idx, field_name, \
            'field', NULL, access_flags, field_descriptor \
     FROM jvm_fields";
const CALLS_JVM: &str = "CREATE VIEW v_calls AS \
     SELECT 'jvm' AS format, method AS caller, callee, 'call' AS kind \
     FROM jvm_method_calls";

const UNITS_WASM: &str = "CREATE VIEW v_units AS \
     SELECT 'wasm' AS format, NULL AS id, NULL AS name, NULL AS parent, \
            NULL AS flags \
     FROM wasm_types WHERE 0";
const MEMBERS_WASM: &str = "CREATE VIEW v_members AS \
     SELECT 'wasm' AS format, function_idx AS id, NULL AS unit_id, \
            COALESCE(NULLIF(export_name, ''), 'func[' || function_idx || ']') AS name, \
            'function' AS kind, opcode_count AS size, NULL AS flags, NULL AS signature \
     FROM wasm_functions";
const CALLS_WASM: &str = "CREATE VIEW v_calls AS \
     SELECT 'wasm' AS format, caller, callee, kind \
     FROM wasm_method_calls";

const UNITS_SPIRV: &str = "CREATE VIEW v_units AS \
     SELECT 'spirv' AS format, entry_point_id AS id, name, \
            NULL AS parent, execution_model AS flags \
     FROM spirv_entry_points";
const MEMBERS_SPIRV: &str = "CREATE VIEW v_members AS \
     SELECT 'spirv' AS format, function_id AS id, NULL AS unit_id, \
            COALESCE(NULLIF(entry_point_names, ''), 'func[' || function_id || ']') AS name, \
            'function' AS kind, instruction_count AS size, control AS flags, \
            NULL AS signature \
     FROM spirv_functions";
const CALLS_SPIRV: &str = "CREATE VIEW v_calls AS \
     SELECT 'spirv' AS format, caller, callee, kind \
     FROM spirv_function_calls";

const UNITS_PYTHON: &str = "CREATE VIEW v_units AS \
     SELECT 'python' AS format, code_idx AS id, qualname AS name, \
            parent_idx AS parent, flags \
     FROM python_code_objects";
const MEMBERS_PYTHON: &str = "CREATE VIEW v_members AS \
     SELECT 'python' AS format, code_idx AS id, parent_idx AS unit_id, \
            qualname AS name, 'code' AS kind, instruction_count AS size, \
            flags, NULL AS signature \
     FROM python_code_objects";
const CALLS_PYTHON: &str = "CREATE VIEW v_calls AS \
     SELECT 'python' AS format, caller, callee_name AS callee, kind \
     FROM python_method_calls";

const UNITS_DOTNET: &str = "CREATE VIEW v_units AS \
     SELECT 'dotnet' AS format, type_id AS id, full_name AS name, \
            extends AS parent, flags \
     FROM dotnet_types WHERE kind = 'typedef'";
const MEMBERS_DOTNET: &str = "CREATE VIEW v_members AS \
     SELECT 'dotnet' AS format, method_idx AS id, class_type_id AS unit_id, name, \
            'method' AS kind, code_size AS size, flags, signature AS signature \
     FROM dotnet_methods \
     UNION ALL \
     SELECT 'dotnet', field_idx, class_type_id, name, \
            'field', NULL, flags, signature \
     FROM dotnet_fields";
const CALLS_DOTNET: &str = "CREATE VIEW v_calls AS \
     SELECT 'dotnet' AS format, method_idx AS caller, \
            callee, 'call' AS kind \
     FROM dotnet_method_calls";

// ELF has no type containers and no attributed call edges (relocations are
// not call sites without disassembly), so v_units/v_calls stay empty. v_members
// maps symbols, preferring .symtab and falling back to .dynsym for stripped
// binaries (the same table an unstripped symtab supersedes).
const UNITS_ELF: &str = "CREATE VIEW v_units AS \
     SELECT 'elf' AS format, NULL AS id, NULL AS name, \
            NULL AS parent, NULL AS flags \
     FROM elf_sections WHERE 0";
const MEMBERS_ELF: &str = "CREATE VIEW v_members AS \
     SELECT 'elf' AS format, symbol_idx AS id, NULL AS unit_id, name, \
            CASE type WHEN 'FUNC' THEN 'function' \
                      WHEN 'OBJECT' THEN 'object' \
                      ELSE lower(type) END AS kind, \
            size, NULL AS flags, NULL AS signature \
     FROM elf_symbols \
     WHERE table_name = 'symtab' \
        OR (table_name = 'dynsym' \
            AND (SELECT count(*) FROM elf_symbols s2 \
                 WHERE s2.file_id = elf_symbols.file_id \
                 AND s2.table_name = 'symtab') = 0)";
const CALLS_ELF: &str = "CREATE VIEW v_calls AS \
     SELECT 'elf' AS format, NULL AS caller, NULL AS callee, 'call' AS kind \
     FROM elf_sections WHERE 0";

// Mach-O has no type containers and no attributed call edges either;
// v_members maps the defined, non-stab symbols (one symtab per slice, so
// no dedup policy is needed).
const UNITS_MACHO: &str = "CREATE VIEW v_units AS \
     SELECT 'macho' AS format, NULL AS id, NULL AS name, \
            NULL AS parent, NULL AS flags \
     FROM macho_sections WHERE 0";
const MEMBERS_MACHO: &str = "CREATE VIEW v_members AS \
     SELECT 'macho' AS format, symbol_idx AS id, NULL AS unit_id, name, \
            'symbol' AS kind, NULL AS size, NULL AS flags, NULL AS signature \
     FROM macho_symbols \
     WHERE undefined = 0 AND stab = 0";
const CALLS_MACHO: &str = "CREATE VIEW v_calls AS \
     SELECT 'macho' AS format, NULL AS caller, NULL AS callee, 'call' AS kind \
     FROM macho_sections WHERE 0";

/// Create the unified views for one dataset. Views are dropped first so
/// re-opening a cache file that already carries them is safe.
pub fn create_views(connection: &Connection, format: Format) -> Result<()> {
    for view in ["v_units", "v_members", "v_calls"] {
        connection.execute(&format!("DROP VIEW IF EXISTS {view}"))?;
    }
    let (units, members, calls) = match format {
        Format::Android => (UNITS_DEX, MEMBERS_DEX, CALLS_DEX),
        Format::Jvm => (UNITS_JVM, MEMBERS_JVM, CALLS_JVM),
        Format::Wasm => (UNITS_WASM, MEMBERS_WASM, CALLS_WASM),
        Format::Spirv => (UNITS_SPIRV, MEMBERS_SPIRV, CALLS_SPIRV),
        Format::Python => (UNITS_PYTHON, MEMBERS_PYTHON, CALLS_PYTHON),
        Format::Dotnet => (UNITS_DOTNET, MEMBERS_DOTNET, CALLS_DOTNET),
        Format::Elf => (UNITS_ELF, MEMBERS_ELF, CALLS_ELF),
        Format::Macho => (UNITS_MACHO, MEMBERS_MACHO, CALLS_MACHO),
    };
    connection.execute(units)?;
    connection.execute(members)?;
    connection.execute(calls)?;
    Ok(())
}
