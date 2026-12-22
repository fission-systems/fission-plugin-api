mod common;

use fission_plugin_sdk::{Client, HelloParams, NamespaceRef, Peer};
use serde_json::json;
use std::io::BufReader;
use std::path::Path;
use std::process::{Command, Stdio};

fn main() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/minimal.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission-plugin-host"))
        .arg("--fixture")
        .arg(&fixture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn host");
    let writer = child.stdin.take().expect("host stdin");
    let reader = BufReader::new(child.stdout.take().expect("host stdout"));
    let mut client = Client::v1(reader, writer);
    let params = HelloParams::new(
        Peer {
            name: "host-api-bench".into(),
            version: "0.1.0".into(),
        },
        vec![NamespaceRef {
            namespace: "analysis".into(),
            versions: vec![1],
        }],
    );
    client.hello_v1(params).expect("hello");

    let iters = 5_000;
    common::time("api binary.info", iters, || client.info().unwrap());
    common::time("api functions.list paged", iters, || {
        client.functions().unwrap()
    });
    common::time("api strings.list paged", iters, || {
        client.strings().unwrap()
    });
    common::time("api xrefs.to indexed", iters, || {
        client.xrefs_to(0x401006).unwrap()
    });
    common::time("api memory.read 2 bytes", iters, || {
        client.read(0x401000, 2).unwrap()
    });
    common::time("api disasm.function cached", iters, || {
        client.disasm_function(0x401000).unwrap()
    });
    common::time("api decompile.function cached", iters, || {
        client.decompile(0x401000).unwrap()
    });
    let _ = client.call("$/shutdown", json!({}));
    drop(client);
    let status = child.wait().expect("wait host");
    assert!(status.success(), "host exited with {status}");
}
