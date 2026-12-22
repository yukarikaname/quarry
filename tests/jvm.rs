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
fn class_exposes_methods_calls_strings_and_fields() {
    let output = run(
        &fixture("Example.class"),
        "select full_descriptor, opcode_count from jvm_methods order by method_idx",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("LExample;->foo()V"), "{text}");
    assert!(text.contains("\"value\":\"5\""), "{text}");

    let output = run(
        &fixture("Example.class"),
        "select method, callee from jvm_method_calls order by callee",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Ljava/lang/Object;-><init>()V"), "{text}");
    assert!(
        text.contains("Ljava/io/PrintStream;->println(Ljava/lang/String;)V"),
        "{text}"
    );
    assert!(text.contains("LExample;->bar()V"), "{text}");

    let output = run(
        &fixture("Example.class"),
        "select value from jvm_method_strings",
    );
    assert!(String::from_utf8(output.stdout).unwrap().contains("hello"));
    let output = run(
        &fixture("Example.class"),
        "select field, using_type from jvm_method_field_accesses",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("Ljava/lang/System;->out:Ljava/io/PrintStream;"),
        "{text}"
    );
    assert!(text.contains("get"), "{text}");
}

#[test]
fn jar_member_loads_via_deflate() {
    let output = run(
        &fixture("example.jar"),
        "select entry_name, major_version from jvm_files",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Example.class"), "{text}");
    assert!(text.contains("\"value\":\"52\""), "{text}");
}

#[test]
fn decode_outputs_javap_style() {
    let output = Command::new(binary())
        .args([
            "decode",
            "--input",
            &fixture("Example.class"),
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
    assert!(text.contains("getstatic #17 // Field"), "{text}");
    assert!(text.contains("ldc #19 // String hello"), "{text}");
    assert!(text.contains("invokestatic #27 // Method"), "{text}");
}

#[test]
fn mixed_android_and_jvm_inputs_are_rejected_explicitly() {
    let output = Command::new(binary())
        .args([
            "query",
            "--input",
            &fixture("minimal.apk"),
            "--input",
            &fixture("Example.class"),
            "--sql",
            "select 1",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("mixed Android and JVM"));
}
