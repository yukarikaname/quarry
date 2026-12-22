//! Integration tests for the Mach-O metadata parser. Fixtures are compiled
//! by tools/make_minimal_macho.sh (system clang) from
//! tools/make_minimal_macho.c: minimal.dylib is a thin dylib for the host
//! architecture, minimal_univ.dylib is a fat arm64+x86_64 universal dylib,
//! and minimal_exec is a thin executable exercising the LC_MAIN entry
//! mapping.

use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn run(fixture: &str, sql: &str) -> Output {
    Command::new(binary())
        .args([
            "query", "--input", fixture, "--sql", sql, "--format", "json",
        ])
        .output()
        .unwrap()
}

fn count(fixture: &str, sql: &str) -> String {
    let output = run(fixture, sql);
    assert!(
        output.status.success(),
        "{sql}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn assert_one(fixture: &str, sql: &str, context: &str) {
    let text = count(fixture, sql);
    assert!(
        text.contains(r#""value":"1""#),
        "{context}: expected exactly one row, got {text}"
    );
}

#[test]
fn thin_dylib_header_and_symbols() {
    let fixture = fixture("minimal.dylib");
    // Header: a dylib with a UUID and version info; the host architecture
    // keeps this portable across build machines.
    assert_one(
        &fixture,
        "select count(*) as n from macho_files where filetype = 'DYLIB' and uuid != '' \
         and minos != '' and arch in ('arm64', 'x86_64')",
        "dylib header",
    );
    // Global function export in __text.
    assert_one(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_export_add' \
         and type = 'SECT' and binding = 'GLOBAL' and section = '__text' and undefined = 0",
        "export_add",
    );
    // Global object in __data.
    assert_one(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_export_counter' \
         and type = 'SECT' and binding = 'GLOBAL' and section = '__data' and undefined = 0",
        "export_counter",
    );
    // Weak and hidden-visibility exports are present (clang may demote the
    // hidden one to LOCAL; its existence and section are what matter).
    assert_one(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_export_weak' and type = 'SECT'",
        "export_weak",
    );
    assert_one(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_export_hidden' \
         and section = '__text'",
        "export_hidden",
    );
    // Imported function: undefined in the symbol table.
    assert_one(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_puts' \
         and type = 'UNDF' and undefined = 1 and section = ''",
        "puts import",
    );
    // Static function: local binding.
    assert_one(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_local_helper' \
         and binding = 'LOCAL' and type = 'SECT'",
        "local_helper",
    );
}

#[test]
fn fat_universal_has_one_rowset_per_slice() {
    let fixture = fixture("minimal_univ.dylib");
    let text = count(
        &fixture,
        "select group_concat(arch) from (select arch from macho_files order by slice_idx)",
    );
    assert!(text.contains("arm64"), "{text}");
    assert!(text.contains("x86_64"), "{text}");
    // Both slices carry the same export set; slice_idx disambiguates.
    let text = count(
        &fixture,
        "select count(*) as n from macho_symbols where name = '_export_add'",
    );
    assert!(text.contains(r#""value":"2""#), "per-slice exports: {text}");
    // Segment/section rows are keyed by (file_id, slice_idx).
    let text = count(
        &fixture,
        "select count(distinct slice_idx) as n from macho_sections where name = '__text'",
    );
    assert!(
        text.contains(r#""value":"2""#),
        "per-slice sections: {text}"
    );
}

#[test]
fn executable_entry_maps_into_text_segment() {
    let fixture = fixture("minimal_exec");
    // LC_MAIN's entryoff is a file offset; the parser maps it through the
    // covering segment into a virtual address inside __TEXT.
    let text = count(
        &fixture,
        "select count(*) as n from macho_files f where filetype = 'EXECUTE' and entry != 0 \
         and exists (select 1 from macho_segments s where s.slice_idx = f.slice_idx \
                     and s.name = '__TEXT' and f.entry >= s.vmaddr \
                     and f.entry < s.vmaddr + s.vmsize)",
    );
    assert!(text.contains(r#""value":"1""#), "entry in __TEXT: {text}");
}

#[test]
fn sections_join_segments() {
    let fixture = fixture("minimal.dylib");
    // Every section's segment_idx resolves to its segment.
    let text = count(
        &fixture,
        "select count(*) as n from macho_sections s join macho_segments g \
         on g.slice_idx = s.slice_idx and g.segment_idx = s.segment_idx",
    );
    let total = count(&fixture, "select count(*) as n from macho_sections");
    // The join count must equal the section count (compare the two values).
    assert!(
        !text.contains(r#""value":"0""#),
        "section/segment join: {text}"
    );
    let joined: u32 = text
        .split("\"value\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let sections: u32 = total
        .split("\"value\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(u32::MAX);
    assert_eq!(joined, sections, "every section joins its segment");
    // __TEXT exists and carries the code section.
    assert_one(
        &fixture,
        "select count(*) as n from macho_sections where name = '__text' and segment = '__TEXT'",
        "__text in __TEXT",
    );
}

#[test]
fn unified_views_map_defined_symbols() {
    let fixture = fixture("minimal.dylib");
    // v_members carries defined symbols as kind 'symbol'.
    assert_one(
        &fixture,
        "select count(*) as n from v_members where name = '_export_add' and kind = 'symbol'",
        "export_add member",
    );
    // Undefined imports and stab symbols are not members.
    let text = count(
        &fixture,
        "select count(*) as n from v_members where name = '_puts'",
    );
    assert!(
        text.contains(r#""value":"0""#),
        "import not a member: {text}"
    );
    // No type containers or call edges.
    let text = count(&fixture, "select count(*) as n from v_units");
    assert!(text.contains(r#""value":"0""#), "v_units empty: {text}");
    let text = count(&fixture, "select count(*) as n from v_calls");
    assert!(text.contains(r#""value":"0""#), "v_calls empty: {text}");
}

#[test]
fn decode_reports_explicitly_for_macho() {
    let output = Command::new(binary())
        .args([
            "decode",
            "--input",
            &fixture("minimal.dylib"),
            "--method",
            "x",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Mach-O"), "{stderr}");
    assert!(stderr.contains("macho_symbols"), "{stderr}");
}
