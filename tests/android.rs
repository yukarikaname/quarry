use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}
fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn run(input: &str, sql: &str) -> Output {
    Command::new(binary())
        .args(["query", "--input", input, "--sql", sql, "--format", "json"])
        .output()
        .expect("run quarry")
}

#[test]
fn dex_metadata_strings_and_calls_match_fixture() {
    let output = run(
        &fixture("minimal.dex"),
        "select (select count(*) from classes) as classes, (select count(*) from methods) as methods, (select count(*) from strings) as strings, (select count(*) from method_calls) as calls, (select count(*) from method_strings) as method_strings",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "\"name\":\"classes\"",
        "\"name\":\"methods\"",
        "\"name\":\"strings\"",
        "\"name\":\"calls\"",
        "\"name\":\"method_strings\"",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert!(text.contains("\"type\":\"int64\",\"value\":\"1\""));

    let output = run(
        &fixture("minimal.dex"),
        "select method, value from method_strings",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LExample;->foo()V"));
    assert!(text.contains("hello"));

    let output = run(
        &fixture("minimal.dex"),
        "select method, callee from method_calls",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LExample;->bar()V"));
}

#[test]
fn dex041_container_expands_into_logical_dex_files() {
    // A single-logical-DEX 041 container parses like its 035 source.
    let output = run(
        &fixture("iface041.dex"),
        "select (select count(*) from methods) as methods, (select count(*) from protos) as protos, (select dex_version from dex_files) as version",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("041"), "{text}");

    let output = run(
        &fixture("iface041.dex"),
        "select descriptor from methods order by method_idx",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LIface;->foo(I)I"), "{text}");
    assert!(text.contains("LIface;->name()Ljava/lang/String;"), "{text}");

    // A two-logical-DEX container expands into two file_ids, each keeping its
    // own methods.
    let output = run(
        &fixture("multi041.dex"),
        "select count(distinct file_id) as files, count(*) as methods from methods",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"name\":\"files\""), "{text}");
    // 2 files, 4 methods total (2 per logical DEX).
    assert!(text.contains("\"value\":\"2\""), "{text}");
    assert!(text.contains("\"value\":\"4\""), "{text}");

    let output = run(
        &fixture("multi041.dex"),
        "select file_id, descriptor from methods order by file_id, method_idx",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LIface;->foo(I)I"), "{text}");
    // The descriptor appears once per logical DEX.
    assert_eq!(text.matches("LIface;->foo(I)I").count(), 2, "{text}");
}

#[test]
fn debug_info_decodes_positions_and_locals() {
    // Fixture: Debug2.calc, cross-checked line-for-line against dexdump.
    // Positions: (0,3) (2,4) (4,5) (6,6), all in Debug2.java.
    let output = run(
        &fixture("debug_info.dex"),
        "select count(*) as n, sum(line = 3) as l3, sum(line = 6) as l6 \
         from debug_line_entries l join methods m \
         on m.method_idx = l.method_idx and m.file_id = l.file_id \
         where m.name = 'calc'",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"value\":\"4\""), "{text}"); // four positions

    let output = run(
        &fixture("debug_info.dex"),
        "select distinct source_file from debug_line_entries",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Debug2.java"), "{text}");

    // Locals: body locals a/b/s (named, typed), parameter x, and this.
    let output = run(
        &fixture("debug_info.dex"),
        "select l.register, l.kind, l.name, l.type_descriptor, \
         l.start_address, l.end_address from debug_locals l join methods m \
         on m.method_idx = l.method_idx and m.file_id = l.file_id \
         where m.name = 'calc' order by l.register",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "\"value\":\"a\"",
        "\"value\":\"b\"",
        "\"value\":\"s\"",
        "\"value\":\"x\"",
        "Ljava/lang/String;",
        "LDebug2;",
        "local",
        "parameter",
    ] {
        assert!(text.contains(expected), "{text} missing {expected}");
    }
    // Five locals total: a, b, s, this, x.
    let output = run(
        &fixture("debug_info.dex"),
        "select count(*) as n from debug_locals l join methods m \
         on m.method_idx = l.method_idx and m.file_id = l.file_id \
         where m.name = 'calc'",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"value\":\"5\""), "{text}");
}

#[test]
fn apk_deflate_member_loads_through_zip_reader() {
    let output = run(
        &fixture("minimal.apk"),
        "select entry_name, dex_version from dex_files",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("classes.dex"));
    assert!(text.contains("035"));

    let output = run(
        &fixture("minimal.apk"),
        "select count(*) as total from method_calls",
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("\"value\":\"1\"")
    );
}

#[test]
fn declared_method_has_opcode_summary() {
    let output = run(
        &fixture("minimal.dex"),
        "select name, opcode_count, opcode_hex from methods where name = 'foo'",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"value\":\"3\""), "{text}");
    assert!(text.contains("1A 71 0E"), "{text}");
}

#[test]
fn decode_cli_renders_smali() {
    let output = Command::new(binary())
        .args([
            "decode",
            "--input",
            &fixture("minimal.dex"),
            "--method",
            "LExample;->foo()V",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(".method public foo()V"), "{text}");
    assert!(text.contains("const-string v0, \"hello\""), "{text}");
    assert!(
        text.contains("invoke-static {}, LExample;->bar()V"),
        "{text}"
    );
}

#[test]
fn persistent_cache_can_be_prepared_and_queried() {
    let cache = std::env::temp_dir().join(format!("quarry-cache-{}.sqlite", std::process::id()));
    std::fs::remove_file(&cache).ok();
    let cache_text = cache.to_string_lossy().into_owned();
    let prepared = Command::new(binary())
        .args([
            "prepare-cache",
            "--input",
            &fixture("minimal.apk"),
            "--output",
            &cache_text,
        ])
        .output()
        .unwrap();
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );
    let output = Command::new(binary())
        .args([
            "query-cache",
            "--cache-file",
            &cache_text,
            "--sql",
            "select count(*) as total from method_calls",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("\"value\":\"1\"")
    );
    // The cache must carry the unified views over materialized real tables.
    let views = Command::new(binary())
        .args([
            "query-cache",
            "--cache-file",
            &cache_text,
            "--sql",
            "select count(*) as total from v_units",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        views.status.success(),
        "{}",
        String::from_utf8_lossy(&views.stderr)
    );
    assert!(
        String::from_utf8(views.stdout)
            .unwrap()
            .contains("\"value\":\"1\"")
    );
    std::fs::remove_file(cache).ok();
}

#[test]
fn manifest_tables_describe_permissions_and_components() {
    let output = run(
        &fixture("manifest.apk"),
        "select (select package from manifest) as pkg, (select count(*) from manifest_permissions) as perms, (select count(*) from manifest_components) as comps, (select count(*) from manifest_filters where kind = 'action') as actions, (select count(*) from manifest_filter_data) as datas, (select count(*) from manifest_query_intents) as qi, (select value from manifest_metadata where name = 'com.example.api_key') as api_key",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"value\":\"com.example.minimal\""), "{text}");
    assert!(text.contains("\"value\":\"SECRET123\""), "{text}");
    // Row cells: pkg, perms=2, comps=3, actions=2, datas=1, qi=3, api_key.
    assert!(
        text.contains("{\"type\":\"int64\",\"value\":\"2\"}"),
        "{text}"
    );
    assert!(
        text.contains("{\"type\":\"int64\",\"value\":\"3\"}"),
        "{text}"
    );
    assert!(
        text.contains("{\"type\":\"int64\",\"value\":\"1\"}"),
        "{text}"
    );
}

#[test]
fn ipa_container_reports_explicitly() {
    // fake.ipa is a zip with a Payload/ layout (created with:
    //   python3 -c "import zipfile; z=zipfile.ZipFile('tests/fixtures/fake.ipa','w');
    //   z.writestr('Payload/Foo.app/Foo', b'dummy'); z.writestr('Payload/Foo.app/Info.plist', b'<plist/>'); z.close()"
    // ). quarry does not extract IPA containers; the error must say so
    // instead of the generic "no readable DEX members".
    let output = run(&fixture("fake.ipa"), "select count(*) from v_units");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("IPA"), "{stderr}");
    assert!(stderr.contains("Mach-O"), "{stderr}");
}
