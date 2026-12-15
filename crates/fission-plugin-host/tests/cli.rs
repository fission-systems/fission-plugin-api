use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/minimal.json")
}

fn run_host(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission-plugin-host"))
        .arg("--fixture")
        .arg(fixture_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            writeln!(stdin, "{}", serde_json::to_string(message).unwrap()).unwrap();
        }
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "host failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn v1_hello_analysis_and_shutdown_over_cli() {
    let responses = run_host(&[
        json!({
            "version": 1, "id": 0, "method": "hello",
            "params": {
                "protocol": {"min": 1, "max": 1},
                "peer": {"name": "cli-test", "version": "0.1.0"},
                "wants": [{"namespace": "analysis", "versions": [1]}],
                "offers": [],
                "limits": {"max_frame_bytes": 1048576, "max_in_flight": 1}
            }
        }),
        json!({"version": 1, "id": 1, "method": "functions.list", "params": {}}),
        json!({"version": 1, "id": 2, "method": "functions.list",
               "params": {"unknown": true}}),
        json!({"version": 1, "id": 3, "method": "$/shutdown", "params": {}}),
    ]);
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["result"]["protocol"], 1);
    assert_eq!(responses[0]["result"]["namespaces"][0]["name"], "analysis");
    assert_eq!(responses[1]["result"].as_array().unwrap().len(), 3);
    assert_eq!(responses[2]["error"]["code"], "invalid_params");
    assert_eq!(responses[3]["result"], json!({}));
}

#[test]
fn v0_session_remains_compatible_over_cli() {
    let responses = run_host(&[
        json!({"version": 0, "id": 0, "method": "hello", "params": {}}),
        json!({"version": 0, "id": 1, "method": "memory.read",
               "params": {"address": "0x401000", "size": 2}}),
    ]);
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["version"], 0);
    assert_eq!(responses[0]["result"]["backend"], "fixture");
    assert_eq!(responses[1]["result"], json!([232, 1]));
}
