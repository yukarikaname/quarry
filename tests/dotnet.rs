use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_quarry")
}
fn fixture() -> String {
    format!("{}/tests/fixtures/minimal.dll", env!("CARGO_MANIFEST_DIR"))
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
fn decode(method: &str) -> String {
    let output = Command::new(binary())
        .args(["decode", "--input", &fixture(), "--method", method])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "decode {method}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn metadata_tables_are_queryable() {
    let output = run("select (select count(*) from dotnet_files) as files, \
         (select count(*) from dotnet_types where kind='typedef') as typedefs, \
         (select count(*) from dotnet_methods) as methods, \
         (select count(*) from dotnet_fields) as fields, \
         (select count(*) from dotnet_method_params) as params, \
         (select count(*) from dotnet_member_refs) as memberrefs");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(r#""value":"1""#), "counts: {text}");
    assert!(text.contains("typedefs"), "{text}");

    let output = run("select name, code_size from dotnet_methods order by method_idx");
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in ["Add", "Sum", "Greet", "Combine"] {
        assert!(text.contains(expected), "{text}");
    }
    // tiny bodies: Add=4, Greet=6, Combine=8; fat body: Sum=18
    assert!(text.contains(r#""value":"4""#), "{text}");
    assert!(text.contains(r#""value":"18""#), "{text}");

    let output = run("select signature_hex from dotnet_methods where name='Add'");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("0002080808"),
        "static (int32,int32)->int32 signature: {text}"
    );

    let output = run(
        "select assembly_name, assembly_version, module_name, runtime_version from dotnet_files",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("v4.0.30319"), "{text}");
}

#[test]
fn signatures_are_rendered() {
    let output = run("select name, signature from dotnet_methods order by method_idx");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    // Add(int32,int32)->int32, Sum(int32)->int32, Greet()->string, Combine
    assert!(text.contains(r#""value":"int32(int32, int32)""#), "{text}");
    assert!(text.contains(r#""value":"int32(int32)""#), "{text}");
    assert!(text.contains(r#""value":"string()""#), "{text}");
    // No signature may be empty for a real assembly.
    let output = run("select count(*) as n from dotnet_methods where signature=''");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(r#""value":"0""#), "empty signatures: {text}");
}

#[test]
fn decode_renders_fixture_methods() {
    let add = decode("Calc.Add");
    assert_eq!(
        add,
        ".maxstack 8\nIL_0000: ldarg.0\nIL_0001: ldarg.1\nIL_0002: add\nIL_0003: ret\n"
    );

    let sum = decode("Calc.Sum");
    assert!(sum.contains("IL_0003: brfalse.s IL_0010\n"), "{sum}");
    assert!(sum.contains("IL_000C: starg.s 0\n"), "{sum}");
    assert!(sum.contains("IL_000E: br.s IL_0002\n"), "{sum}");
    assert!(sum.starts_with(".maxstack 2\n"), "{sum}");

    let greet = decode("Calc.Greet");
    assert!(greet.contains("IL_0000: ldstr \"hi\"\n"), "{greet}");
    assert!(greet.contains("IL_0005: ret\n"), "{greet}");

    let combine = decode("Calc.Combine");
    assert!(combine.contains("IL_0002: call Calc::Add\n"), "{combine}");
}

#[test]
fn method_calls_record_call_edges() {
    // The fixture's only call site is Calc.Combine -> Calc::Add, decoded
    // above as `IL_0002: call Calc::Add`. The call graph must carry exactly
    // that edge, resolved to a MethodDef.
    let output = run("select count(*) as n from dotnet_method_calls");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(r#""value":"1""#), "{text}");

    let output = run(
        "select method_idx, opcode, callee_kind, callee_method_idx, callee \
         from dotnet_method_calls",
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Calc::Add"), "{text}");
    assert!(text.contains("methoddef"), "{text}");
    // caller method_idx 3 (Combine), callee_method_idx 0 (Add).
    assert!(text.contains(r#""value":"3""#), "{text}");
    assert!(text.contains(r#""value":"0""#), "{text}");
}

#[test]
fn user_strings_are_queryable() {
    // The fixture's #US heap holds exactly one literal: Greet's ldstr
    // "hi". The offset column carries the value ldstr tokens reference
    // (0x70000000 | offset), i.e. heap offset 1 here.
    let output =
        run("select count(*) as n from dotnet_user_strings where offset = 1 and value = 'hi'");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(r#""value":"1""#), "hi literal: {text}");

    let output = run("select count(*) as n from dotnet_user_strings");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(r#""value":"1""#),
        "total user strings: {text}"
    );
}

#[test]
fn local_variable_signatures_are_decoded() {
    // Sum's fat body carries a LocalVarSig token → StandAloneSig row → blob
    // `07 01 08`: LOCAL_SIG header (0x07) + count 1 + int32 — the exact shape
    // mcs/Roslyn emit (ECMA-335 II.23.2.6). monodis renders the same fixture
    // as `.locals init (int32 V_0)`.
    let output = run(
        "select count(*) as n from dotnet_locals l join dotnet_methods m \
         on m.method_idx = l.method_idx where m.name = 'Sum' and l.ordinal = 0 \
         and l.type = 'int32'",
    );
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(r#""value":"1""#), "Sum locals: {text}");

    // Tiny-bodied methods (no LocalVarSig token) must not contribute rows.
    let output = run("select count(*) as n from dotnet_locals");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(r#""value":"1""#), "total locals rows: {text}");
}

#[test]
fn unknown_method_reports_explicitly() {
    let output = Command::new(binary())
        .args(["decode", "--input", &fixture(), "--method", "Calc.Nope"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not found"), "{stderr}");
}
