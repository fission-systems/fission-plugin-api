use fission_plugin_sdk::{negotiate, Client, HelloParams, NamespaceRef, Negotiated, Peer};
use serde_json::json;
use std::cell::Cell;
use std::io::Cursor;
use std::rc::Rc;

fn hello_params() -> HelloParams {
    HelloParams::new(
        Peer {
            name: "regression-test".into(),
            version: "0.1.0".into(),
        },
        vec![NamespaceRef {
            namespace: "analysis".into(),
            versions: vec![1],
        }],
    )
}

#[test]
fn v1_client_falls_back_to_v0_when_peer_only_speaks_v0() {
    let connections = Rc::new(Cell::new(0));
    let connect = || {
        let index = connections.get();
        connections.set(index + 1);
        let responses: &'static [u8] = if index == 0 {
            b"{\"version\":0,\"id\":0,\"error\":{\"code\":\"version_mismatch\",\"message\":\"v0 only\"}}\n"
        } else {
            b"{\"version\":0,\"id\":0,\"result\":{\"backend\":\"fixture\",\"capabilities\":[\"functions.list\"]}}\n"
        };
        Ok((Cursor::new(responses), Vec::new()))
    };
    let (client, negotiated) = negotiate(connect, hello_params()).unwrap();
    assert_eq!(client.version(), 0);
    assert_eq!(negotiated.version(), 0);
    match negotiated {
        Negotiated::V0(hello) => assert_eq!(hello.backend, "fixture"),
        Negotiated::V1(_) => panic!("expected v0 fallback"),
    }
    assert_eq!(connections.get(), 2);
}

#[test]
fn unknown_error_codes_are_normalized_without_losing_data() {
    let response =
        b"{\"version\":0,\"id\":0,\"error\":{\"code\":\"future\",\"message\":\"newer\",\"data\":{\"n\":1}}}\n";
    let mut client = Client::new(Cursor::new(&response[..]), Vec::new());
    let error = client.functions().unwrap_err();
    assert_eq!(error.code, "backend");
    assert_eq!(error.message, "newer");
    assert_eq!(error.data, Some(json!({"n": 1})));
}

#[test]
fn large_v1_lists_use_analysis_page_when_advertised() {
    let responses = concat!(
        r#"{"version":1,"id":0,"result":{"protocol":1,"peer":{"name":"fixture","version":"0.1.0"},"namespaces":[{"name":"analysis","version":1,"methods":["functions.list","analysis.page"],"features":{"paging":true,"max_page_items":2}}],"capabilities":["functions.list","analysis.page"],"limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}"#,
        "\n",
        r#"{"version":1,"id":1,"result":{"items":[{"address":"0x401000","name":"a","size":16,"name_is_generic":false},{"address":"0x401010","name":"b","size":16,"name_is_generic":false}],"next_offset":2}}"#,
        "\n",
        r#"{"version":1,"id":2,"result":{"items":[{"address":"0x401020","name":"c","size":16,"name_is_generic":false}],"next_offset":null}}"#,
        "\n"
    );
    let mut writer = Vec::new();
    let mut client = Client::v1(Cursor::new(responses.as_bytes()), &mut writer);
    client.hello_v1(hello_params()).unwrap();
    let functions = client.functions().unwrap();
    assert_eq!(
        functions
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    let sent = String::from_utf8(writer).unwrap();
    let lines: Vec<&str> = sent.lines().collect();
    assert_eq!(lines.len(), 3);
    let page: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(page["method"], "analysis.page");
    assert_eq!(page["params"]["method"], "functions.list");
    assert_eq!(page["params"]["limit"], 2);
    assert_eq!(page["params"]["offset"], 0);
    let second: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(second["params"]["offset"], 2);
}

#[test]
fn notifications_are_queued_in_order_and_do_not_consume_the_response() {
    let responses = concat!(
        "{\"version\":1,\"method\":\"$/log\",\"params\":{\"level\":\"info\",\"message\":\"one\"}}\n",
        "{\"version\":1,\"method\":\"$/progress\",\"params\":{\"token\":\"t\",\"message\":\"two\"}}\n",
        "{\"version\":1,\"id\":0,\"result\":[]}\n"
    );
    let mut client = Client::v1(Cursor::new(responses.as_bytes()), Vec::new());
    assert!(client.functions().unwrap().is_empty());
    let notifications = client.take_notifications();
    assert_eq!(notifications.len(), 2);
    assert_eq!(notifications[0].method, "$/log");
    assert_eq!(notifications[1].method, "$/progress");
}
