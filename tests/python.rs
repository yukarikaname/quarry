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
        .unwrap()
}

#[test]
fn pyc_nested_code_calls_and_disassembly_work() {
    let output = run(
        &fixture("example.pyc"),
        "select code_idx, name, instruction_count from python_code_objects order by code_idx",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("<module>"), "{text}");
    assert!(text.contains("square"), "{text}");
    assert!(text.contains("main"), "{text}");

    let output = run(
        &fixture("example.pyc"),
        "select caller, callee_name, resolved, arg_count from python_method_calls where resolved = 1",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("square"), "{text}");
    assert!(
        text.contains("\"resolved\":1") || text.contains("\"value\":\"1\""),
        "{text}"
    );

    let output = Command::new(binary())
        .args([
            "decode",
            "--input",
            &fixture("example.pyc"),
            "--method",
            "main",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LOAD_GLOBAL"), "{text}");
    assert!(text.contains("CALL"), "{text}");
    assert!(text.contains("RETURN_VALUE"), "{text}");
}

#[test]
fn complex_corpus_has_expected_shape() {
    let output = run(
        &fixture("make_minimal_class.pyc"),
        "select (select count(*) from python_code_objects) as code_objects, (select count(*) from python_instructions) as instructions, (select count(*) from python_method_calls) as calls, (select count(*) from python_method_calls where resolved = 1) as resolved_calls",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "\"value\":\"11\"",
        "\"value\":\"599\"",
        "\"value\":\"88\"",
        "\"value\":\"19\"",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }

    let output = Command::new(binary())
        .args([
            "decode",
            "--input",
            &fixture("make_minimal_class.pyc"),
            "--method",
            "utf8",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LOAD_ATTR"), "{text}");
    assert!(text.contains("LOAD_CONST"), "{text}");
}

#[test]
fn nested_function_relationship_is_preserved() {
    let output = run(
        &fixture("nested.pyc"),
        "select parent_idx, child_idx, name from python_nested_functions order by child_idx",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("outer"), "{text}");
    assert!(text.contains("inner"), "{text}");
    assert!(
        text.contains("\"parent_idx\":0") || text.contains("\"value\":\"0\""),
        "{text}"
    );
}
