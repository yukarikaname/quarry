use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}
fn fixture() -> String {
    format!("{}/tests/fixtures/example.spv", env!("CARGO_MANIFEST_DIR"))
}
fn run(sql: &str) -> Output {
    Command::new(binary())
        .args([
            "query",
            "--input",
            &fixture(),
            "--sql",
            sql,
            "--format",
            "json",
        ])
        .output()
        .unwrap()
}

#[test]
fn spirv_functions_constants_and_calls_are_queryable() {
    let output =
        run("select function_id, entry_point_names from spirv_functions order by function_id");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("main"), "{text}");

    let output = run("select result_id, value_kind, long_value from spirv_constants");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("\"value\":\"int\""), "{text}");
    assert!(
        text.contains("\"long_value\":\"9\"") || text.contains("\"value\":\"9\""),
        "{text}"
    );

    let output = run("select caller, callee, kind from spirv_function_calls");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("main"), "{text}");
    assert!(text.contains("square"), "{text}");
    assert!(text.contains("OpFunctionCall"), "{text}");
}

#[test]
fn spirv_decode_matches_function_structure() {
    let output = Command::new(binary())
        .args(["decode", "--input", &fixture(), "--method", "main"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    // Exact operand spacing: regressions here once dropped separators.
    assert!(text.contains("%4 = OpFunctionCall %6 %2 %9\n"), "{text}");
    assert!(text.contains("%12 = OpLabel\n"), "{text}");
    assert!(text.contains("OpReturn\n"), "{text}");

    let output = Command::new(binary())
        .args(["decode", "--input", &fixture(), "--method", "square"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("%3 = OpIMul %6 %10 %10\n"), "{text}");
    assert!(text.contains("%10 = OpFunctionParameter %6\n"), "{text}");
    assert!(text.contains("OpReturnValue %3\n"), "{text}");
}

#[test]
fn spirv_decode_renders_variable_load_and_store() {
    let output = Command::new(binary())
        .args(["decode", "--input", &fixture(), "--method", "loadstore"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("%15 = OpFunction %5 None %7\n"), "{text}");
    assert!(text.contains("%17 = OpLabel\n"), "{text}");
    assert!(text.contains("%16 = OpVariable %13 Function\n"), "{text}");
    assert!(text.contains("%18 = OpLoad %6 %16\n"), "{text}");
    assert!(text.contains("OpStore %16 %18\n"), "{text}");
    assert!(text.contains("OpReturn\n"), "{text}");
}
