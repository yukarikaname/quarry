use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}
fn fixture() -> String {
    format!("{}/tests/fixtures/example.wasm", env!("CARGO_MANIFEST_DIR"))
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
fn wasm_functions_exports_and_calls_are_queryable() {
    let output = run(
        "select function_idx, imported, export_name, opcode_count from wasm_functions order by function_idx",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("main"), "{text}");
    assert!(text.contains("\"value\":\"6\""), "{text}");

    let output =
        run("select caller, callee, kind from wasm_method_calls order by callee_function_idx");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("func[2]"), "{text}");
    assert!(text.contains("func[0]"), "{text}");
    assert!(text.contains("func[1]"), "{text}");
}

#[test]
fn wasm_constants_and_decode_work() {
    let output =
        run("select number_type, long_value from wasm_method_numbers order by long_value desc");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("i32"), "{text}");
    assert!(text.contains("9"), "{text}");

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
    assert!(text.contains("i32.const 9"), "{text}");
    assert!(text.contains("call 0 ; $env.add"), "{text}");
    assert!(
        !text.contains("i32.mul"),
        "main unexpectedly contains square body: {text}"
    );
}
