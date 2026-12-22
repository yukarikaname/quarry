use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn stdio_mcp_executes_full_dataset_workflow() {
    let input = format!("{}/tests/fixtures/minimal.apk", env!("CARGO_MANIFEST_DIR"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_quarry"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let requests = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{{}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"open_dataset\",\"arguments\":{{\"inputs\":[\"{input}\"]}}}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"query\",\"arguments\":{{\"dataset_id\":\"dataset-1\",\"sql\":[\"select descriptor from classes\",\"select method,callee from method_calls\"]}}}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"close_dataset\",\"arguments\":{{\"dataset_id\":\"dataset-1\"}}}}}}\n"
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines = stdout.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 5, "{stdout}");
    assert!(stdout.contains("\"serverInfo\""), "{stdout}");
    assert!(stdout.contains("open_dataset"), "{stdout}");
    assert!(stdout.contains("LExample;->bar()V"), "{stdout}");
    assert!(stdout.contains("\"closed\":true"), "{stdout}");
}
