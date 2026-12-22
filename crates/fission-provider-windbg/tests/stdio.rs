//! Session rules checked against the real provider process over stdio. None of
//! these reach a debug target, so they hold on every OS.

use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

/// Send every message in one write, close stdin, and return the responses.
fn run_provider(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission-provider-windbg"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "provider failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn hello(max_frame_bytes: u32) -> Value {
    json!({
        "version": 1, "id": 0, "method": "hello",
        "params": {
            "protocol": {"min": 1, "max": 1},
            "peer": {"name": "stdio-test", "version": "0.1.0"},
            "wants": [{"namespace": "debug", "versions": [1]}],
            "offers": [],
            "limits": {"max_frame_bytes": max_frame_bytes, "max_in_flight": 1}
        }
    })
}

fn request(id: u64, method: &str) -> Value {
    json!({"version": 1, "id": id, "method": method, "params": {}})
}

fn cancel(version: u32) -> Value {
    json!({"version": version, "method": "$/cancel", "params": {"id": 7}})
}

#[test]
fn a_notification_gets_no_response_and_keeps_the_session() {
    let responses = run_provider(&[
        hello(1 << 20),
        cancel(1),
        request(1, "debug.breakpoint.list"),
    ]);
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[1]["id"], 1);
    assert_eq!(responses[1]["error"]["code"], "bad_state");
}

#[test]
fn a_notification_before_hello_ends_the_session() {
    let responses = run_provider(&[cancel(1), hello(1 << 20)]);
    assert!(responses.is_empty(), "{responses:?}");
}

#[test]
fn a_notification_with_the_wrong_version_ends_the_session() {
    let responses = run_provider(&[
        hello(1 << 20),
        cancel(0),
        request(1, "debug.breakpoint.list"),
    ]);
    assert_eq!(responses.len(), 1, "{responses:?}");
}

#[test]
fn shutdown_answers_once_and_ignores_later_requests() {
    let responses = run_provider(&[
        hello(1 << 20),
        request(1, "$/shutdown"),
        request(2, "debug.breakpoint.list"),
    ]);
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[1], json!({"version": 1, "id": 1, "result": {}}));
}

#[test]
fn a_response_above_the_peer_frame_cap_becomes_resource_exhausted() {
    // The hello result lists every method, so it cannot fit in 256 bytes.
    let responses = run_provider(&[hello(256), request(1, "debug.breakpoint.list")]);
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[0]["id"], 0);
    assert_eq!(responses[0]["error"]["code"], "resource_exhausted");
    assert_eq!(responses[1]["error"]["code"], "bad_state");
}
