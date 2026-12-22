use std::path::PathBuf;
use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}

fn temp_file(name: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("quarry-test-{}-{nonce}-{name}", std::process::id()))
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("run quarry")
}

#[test]
fn query_supports_json_and_multiple_statements() {
    let output = run(&[
        "query",
        "--sql",
        "select 1 as n, 'hello' as text",
        "--sql",
        "select n + 1 from (select 2 as n)",
        "--format",
        "json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"statement_index\":0"));
    assert!(stdout.contains("\"statement_index\":1"));
    assert!(stdout.contains("\"value\":\"hello\""));
    assert!(stdout.contains("\"int64\",\"value\":\"3\""));
}

#[test]
fn persistent_database_tables_and_describe() {
    let db = temp_file("basic.sqlite");
    let db_text = db.to_string_lossy().into_owned();
    let output = run(&[
        "query",
        "--database",
        &db_text,
        "--sql",
        "create table sample(id integer primary key, name text); insert into sample values(1, 'one'), (2, 'two');",
        "--sql",
        "select count(*) as total from sample",
        "--format",
        "json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("\"value\":\"2\"")
    );
    let tables = run(&["tables", "--database", &db_text]);
    assert!(String::from_utf8(tables.stdout).unwrap().contains("sample"));
    let describe = run(&["describe", "sample", "--database", &db_text]);
    let text = String::from_utf8(describe.stdout).unwrap();
    assert!(text.contains("id") && text.contains("name") && text.contains("INTEGER"));
    std::fs::remove_file(db).ok();
}

#[test]
fn csv_import_creates_typed_table() {
    let db = temp_file("import.sqlite");
    let input = temp_file("people.csv");
    std::fs::write(&input, "name,age,score\nAlice,42,9.5\nBob,7,8\n").unwrap();
    let db_text = db.to_string_lossy().into_owned();
    let input_text = input.to_string_lossy().into_owned();
    let imported = run(&[
        "import",
        "csv",
        &input_text,
        "--table",
        "people",
        "--database",
        &db_text,
    ]);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let output = run(&[
        "query",
        "--database",
        &db_text,
        "--sql",
        "select name, age + 1 as older from people order by age desc",
        "--format",
        "csv",
    ]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Alice,43"), "{text}");
    std::fs::remove_file(db).ok();
    std::fs::remove_file(input).ok();
}

#[test]
fn readonly_database_rejects_writes() {
    let db = temp_file("readonly.sqlite");
    let db_text = db.to_string_lossy().into_owned();
    assert!(
        run(&[
            "query",
            "--database",
            &db_text,
            "--sql",
            "create table t(x)"
        ])
        .status
        .success()
    );
    let output = run(&[
        "query",
        "--database",
        &db_text,
        "--readonly",
        "--sql",
        "insert into t values(1)",
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("readonly"));
    std::fs::remove_file(db).ok();
}

#[test]
fn named_cache_and_interactive_alias_work() {
    let cached = run(&[
        "query",
        "--cache",
        "numbers=select 1 as n union all select 2",
        "--sql",
        "select sum(n) as total from numbers",
        "--format",
        "json",
    ]);
    assert!(
        cached.status.success(),
        "{}",
        String::from_utf8_lossy(&cached.stderr)
    );
    assert!(
        String::from_utf8(cached.stdout)
            .unwrap()
            .contains("\"value\":\"3\"")
    );

    let mut shell = Command::new(binary())
        .args(["query", "--interactive"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    shell
        .stdin
        .take()
        .unwrap()
        .write_all(b"create table t(x);\ninsert into t values(9);\nselect * from t;\n.quit\n")
        .unwrap();
    let output = shell.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8(output.stdout).unwrap().contains("9"));
}

#[test]
fn one_shot_lazy_prepares_named_tables_and_cache_bodies() {
    let apk = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/minimal.apk");
    // A named table is prepared from the SQL text itself.
    let out = run(&[
        "query",
        "--input",
        apk,
        "--sql",
        "select count(*) as n from method_calls",
        "--format",
        "csv",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().last().unwrap().trim(), "1", "{text}");
    // Unified views expand to their DEX base tables.
    let out = run(&[
        "query",
        "--input",
        apk,
        "--sql",
        "select count(*) as n from v_calls",
        "--format",
        "csv",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().last().unwrap().trim(), "1", "{text}");
    // A --cache view body counts as a reference when deciding what to build.
    let out = run(&[
        "query",
        "--input",
        apk,
        "--sql",
        "select count(*) as n from c",
        "--cache",
        "c=SELECT count(*) AS n FROM method_calls",
        "--format",
        "csv",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().last().unwrap().trim(), "1", "{text}");
}
