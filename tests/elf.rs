//! Integration tests for the ELF metadata parser. Fixtures are compiled by
//! tools/make_minimal_elf.sh (NDK clang) from tools/make_minimal_elf.c:
//! minimal.so is ELF64/aarch64 with SHT_RELA relocations, minimal32.so is
//! ELF32/arm with SHT_REL relocations.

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

/// Assert exactly one row matches the predicate SQL (count(*) = 1).
fn assert_one(fixture: &str, predicate: &str, context: &str) {
    let output = run(
        fixture,
        &format!("select count(*) as n from elf_files where {predicate}"),
    );
    assert!(
        output.status.success(),
        "{context}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(r#""value":"1""#),
        "{context}: expected one matching row, got {text}"
    );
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

#[test]
fn elf64_header_and_sections_are_queryable() {
    let fixture = fixture("minimal.so");
    assert_one(
        &fixture,
        "class = 2 and endian = 'little' and type = 'DYN' and machine = 'aarch64' and os_abi = 0",
        "ELF64 aarch64 shared object header",
    );
    // The structurally important sections must be present and typed.
    for (name, sec_type) in [
        (".text", "PROGBITS"),
        (".dynsym", "DYNSYM"),
        (".dynstr", "STRTAB"),
        (".rela.plt", "RELA"),
        (".rela.dyn", "RELA"),
        (".rodata", "PROGBITS"),
        (".data", "PROGBITS"),
        (".dynamic", "DYNAMIC"),
        (".shstrtab", "STRTAB"),
    ] {
        let text = count(
            &fixture,
            &format!(
                "select count(*) as n from elf_sections where name = '{name}' and type = '{sec_type}'"
            ),
        );
        assert!(text.contains(r#""value":"1""#), "section {name}: {text}");
    }
    // Program headers: at least the LOAD segments and the dynamic segment.
    let text = count(
        &fixture,
        "select count(*) as n from elf_segments where type = 'LOAD'",
    );
    assert!(!text.contains(r#""value":"0""#), "LOAD segments: {text}");
    let text = count(
        &fixture,
        "select count(*) as n from elf_segments where type = 'DYNAMIC'",
    );
    assert!(text.contains(r#""value":"1""#), "DYNAMIC segment: {text}");
}

#[test]
fn symbols_cover_export_import_and_local_shapes() {
    let fixture = fixture("minimal.so");
    // Global defined function export.
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'export_add' and table_name = 'symtab' \
         and bind = 'GLOBAL' and type = 'FUNC' and visibility = 'DEFAULT' and shndx = '.text' \
         and undefined = 0",
    );
    assert!(text.contains(r#""value":"1""#), "export_add: {text}");
    // Weak function export.
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'export_weak' \
         and table_name = 'symtab' and bind = 'WEAK' \
         and type = 'FUNC' and undefined = 0",
    );
    assert!(text.contains(r#""value":"1""#), "export_weak: {text}");
    // Hidden-visibility export (clang demotes it to LOCAL since nothing
    // outside references it — the visibility marker must survive).
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'export_hidden' \
         and visibility = 'HIDDEN'",
    );
    assert!(text.contains(r#""value":"1""#), "export_hidden: {text}");
    // Global object.
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'export_counter' \
         and table_name = 'symtab' \
         and type = 'OBJECT' and shndx = '.data' and undefined = 0",
    );
    assert!(text.contains(r#""value":"1""#), "export_counter: {text}");
    // Static function: LOCAL, symtab-only.
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'local_helper' \
         and bind = 'LOCAL' and table_name = 'symtab'",
    );
    assert!(text.contains(r#""value":"1""#), "local_helper: {text}");
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'local_helper' and table_name = 'dynsym'",
    );
    assert!(
        text.contains(r#""value":"0""#),
        "local_helper not dynamic: {text}"
    );
    // Imported function: UNDEF in both tables.
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'abort' and undefined = 1 \
         and shndx = 'UNDEF' and table_name = 'dynsym'",
    );
    assert!(text.contains(r#""value":"1""#), "abort import: {text}");
    // The mandated empty first symbol exists in every table.
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where symbol_idx = 0 and name = ''",
    );
    assert!(!text.contains(r#""value":"0""#), "empty symbol 0: {text}");
}

#[test]
fn relocations_and_dynamic_tags_resolve() {
    let fixture = fixture("minimal.so");
    // The abort() call site must appear as a JUMP_SLOT-style import
    // relocation in .rela.plt targeting .got.plt (R_AARCH64_JUMP_SLOT = 1026).
    let text = count(
        &fixture,
        "select count(*) as n from elf_relocations where source = '.rela.plt' \
         and symbol = 'abort' and section = '.got.plt' and type = 1026",
    );
    assert!(text.contains(r#""value":"1""#), "abort relocation: {text}");
    // RELA entries carry explicit addends; RELATIVE relocations resolve to
    // no symbol (sym_idx 0).
    let text = count(
        &fixture,
        "select count(*) as n from elf_relocations where type = 1027 and symbol = '' \
         and addend is not null",
    );
    assert!(!text.contains(r#""value":"0""#), "RELATIVE entries: {text}");
    // Dependencies and soname from the .dynamic table.
    let text = count(
        &fixture,
        "select count(*) as n from elf_dynamic where tag = 'NEEDED' and name = 'libc.so'",
    );
    assert!(text.contains(r#""value":"1""#), "NEEDED libc.so: {text}");
    let text = count(
        &fixture,
        "select count(*) as n from elf_dynamic where tag = 'SONAME' and name = 'minimal.so'",
    );
    assert!(text.contains(r#""value":"1""#), "SONAME: {text}");
}

#[test]
fn elf32_with_rel_relocations_parses() {
    let fixture = fixture("minimal32.so");
    assert_one(
        &fixture,
        "class = 1 and endian = 'little' and type = 'DYN' and machine = 'arm'",
        "ELF32 arm shared object header",
    );
    // 32-bit ARM toolchains emit SHT_REL (addends live in the target
    // section, not in the entry).
    let text = count(
        &fixture,
        "select count(*) as n from elf_relocations where source = '.rel.plt' and symbol != ''",
    );
    assert!(!text.contains(r#""value":"0""#), "rel.plt entries: {text}");
    // SHT_REL addends are read from the word at the target virtual address
    // (r_offset is an image vaddr, resolved through the covering PROGBITS
    // section — .rel.dyn's sh_info is 0 and names no target).
    let text = count(
        &fixture,
        "select count(*) as n from elf_relocations where source = '.rel.plt' and addend is not null",
    );
    assert!(!text.contains(r#""value":"0""#), "rel.plt addends: {text}");
    let text = count(
        &fixture,
        "select count(*) as n from elf_symbols where name = 'export_add' \
         and table_name = 'symtab' and type = 'FUNC'",
    );
    assert!(
        text.contains(r#""value":"1""#),
        "export_add (elf32): {text}"
    );
}

#[test]
fn unified_views_map_symbols_and_stay_honest() {
    let fixture = fixture("minimal.so");
    // v_members carries the function exports (symtab preferred over dynsym,
    // so each symbol appears exactly once).
    let text = count(
        &fixture,
        "select count(*) as n from v_members where name = 'export_add' and kind = 'function'",
    );
    assert!(text.contains(r#""value":"1""#), "export_add member: {text}");
    // ELF has no type containers and no attributed call edges.
    let text = count(&fixture, "select count(*) as n from v_units");
    assert!(text.contains(r#""value":"0""#), "v_units empty: {text}");
    let text = count(&fixture, "select count(*) as n from v_calls");
    assert!(text.contains(r#""value":"0""#), "v_calls empty: {text}");
}

#[test]
fn decode_reports_explicitly_for_elf() {
    let output = Command::new(binary())
        .args([
            "decode",
            "--input",
            &fixture("minimal.so"),
            "--method",
            "export_add",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ELF"), "{stderr}");
    assert!(stderr.contains("elf_symbols"), "{stderr}");
}
