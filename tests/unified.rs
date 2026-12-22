//! Integration tests for the unified cross-format views (v_units,
//! v_members, v_calls): every format exposes them with identical column
//! schemas, and per-format mappings return sensible content.

use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}

fn query(fixture: &str, sql: &str) -> String {
    let output = Command::new(binary())
        .args([
            "query", "--input", fixture, "--sql", sql, "--format", "json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "query on {fixture} failed: {}\nsql: {sql}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Column names of a view, in order (from the result metadata; a limit-0
/// select still reports columns, even for empty views).
fn view_columns(fixture: &str, view: &str) -> Vec<String> {
    let text = query(fixture, &format!("select * from {view} limit 0"));
    let start = text
        .find("\"columns\":[")
        .unwrap_or_else(|| panic!("{view} on {fixture}: no columns metadata in {text}"));
    let end = text.find("\"rows\":").unwrap_or(text.len());
    let section = &text[start..end];
    let mut names = Vec::new();
    let mut rest = section;
    while let Some(pos) = rest.find("\"name\":\"") {
        rest = &rest[pos + "\"name\":\"".len()..];
        let stop = rest.find('"').unwrap();
        names.push(rest[..stop].to_string());
        rest = &rest[stop..];
    }
    names
}

#[test]
fn every_format_exposes_identical_view_schemas() {
    let fixtures = [
        "tests/fixtures/minimal.apk",
        "tests/fixtures/Example.class",
        "tests/fixtures/example.wasm",
        "tests/fixtures/example.spv",
        "tests/fixtures/example.pyc",
        "tests/fixtures/minimal.dll",
        "tests/fixtures/minimal.so",
    ];
    for fixture in fixtures {
        assert_eq!(
            view_columns(fixture, "v_units"),
            ["format", "id", "name", "parent", "flags"],
            "{fixture} v_units schema"
        );
        assert_eq!(
            view_columns(fixture, "v_members"),
            [
                "format",
                "id",
                "unit_id",
                "name",
                "kind",
                "size",
                "flags",
                "signature"
            ],
            "{fixture} v_members schema"
        );
        assert_eq!(
            view_columns(fixture, "v_calls"),
            ["format", "caller", "callee", "kind"],
            "{fixture} v_calls schema"
        );
    }
}

#[test]
fn dex_views_map_classes_methods_and_calls() {
    let fixture = "tests/fixtures/minimal.apk";
    let units = query(fixture, "select format, name from v_units");
    assert!(units.contains("\"dex\""), "{units}");
    assert!(units.contains("LExample;"), "{units}");
    let members = query(
        fixture,
        "select kind, count(*) from v_members group by kind order by kind",
    );
    assert!(members.contains("method"), "{members}");
    // The unified join key works: every member's unit_id resolves to a unit.
    let orphans = query(
        fixture,
        "select count(*) from v_members m left join v_units u on u.id = m.unit_id where u.id is null",
    );
    assert!(
        orphans.contains("\"value\":\"0\""),
        "orphan members: {orphans}"
    );
}

#[test]
fn wasm_and_spirv_views_have_no_orphan_units() {
    // WASM has no unit concept: v_units is empty but present.
    let units = query(
        "tests/fixtures/example.wasm",
        "select count(*) from v_units",
    );
    assert!(units.contains("\"value\":\"0\""), "{units}");
    let members = query(
        "tests/fixtures/example.wasm",
        "select count(*) from v_members where name is not null",
    );
    assert!(!members.contains("\"value\":\"0\""), "{members}");

    // SPIR-V units are entry points; members are functions.
    let spirv = query(
        "tests/fixtures/example.spv",
        "select (select count(*) from v_units) u, (select count(*) from v_members) m",
    );
    assert!(!spirv.contains("\"value\":\"0\""), "{spirv}");
}

#[test]
fn python_and_dotnet_views_carry_names() {
    let python = query(
        "tests/fixtures/example.pyc",
        "select name, kind from v_members limit 5",
    );
    assert!(python.contains("code"), "{python}");

    let dotnet = query("tests/fixtures/minimal.dll", "select name from v_units");
    assert!(dotnet.contains("Calc"), "{dotnet}");
    let members = query(
        "tests/fixtures/minimal.dll",
        "select count(*) from v_members where kind = 'method'",
    );
    assert!(members.contains("\"value\":\"4\""), "{members}");
}

#[test]
fn same_query_shape_works_across_formats() {
    // The agent-facing promise: one SQL pattern, every format.
    for fixture in [
        "tests/fixtures/minimal.apk",
        "tests/fixtures/Example.class",
        "tests/fixtures/example.wasm",
        "tests/fixtures/example.spv",
        "tests/fixtures/example.pyc",
        "tests/fixtures/minimal.dll",
    ] {
        let text = query(
            fixture,
            "select format, count(*) as n from v_calls group by format",
        );
        assert!(text.contains("\"format\""), "{fixture}: {text}");
        let members = query(
            fixture,
            "select format, kind, count(*) as n from v_members group by format, kind",
        );
        assert!(members.contains("\"format\""), "{fixture}: {members}");
    }
}
