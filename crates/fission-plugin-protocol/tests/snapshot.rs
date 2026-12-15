use fission_plugin_protocol::{Error, Notification, Outcome, Page, Request, Response};
use serde_json::json;

#[test]
fn v0_request_wire_shape_is_stable() {
    let request = Request {
        version: 0,
        id: 7,
        method: "functions.list".into(),
        params: json!({}),
    };
    assert_eq!(
        serde_json::to_string(&request).unwrap(),
        r#"{"version":0,"id":7,"method":"functions.list","params":{}}"#
    );
}

#[test]
fn errors_omit_absent_data() {
    assert_eq!(
        serde_json::to_string(&Error::new("not_found", "none")).unwrap(),
        r#"{"code":"not_found","message":"none"}"#
    );
    assert_eq!(
        serde_json::to_string(&Error::new("timeout", "late").with_data(json!({"ms": 10}))).unwrap(),
        r#"{"code":"timeout","message":"late","data":{"ms":10}}"#
    );
}

#[test]
fn v1_notification_and_response_wire_shapes_are_stable() {
    let notification = Notification {
        version: 1,
        method: "$/log".into(),
        params: json!({"level": "info", "message": "ready"}),
    };
    assert_eq!(
        serde_json::to_string(&notification).unwrap(),
        r#"{"version":1,"method":"$/log","params":{"level":"info","message":"ready"}}"#
    );
    let response = Response {
        version: 1,
        id: 4,
        outcome: Outcome::Ok { result: json!({}) },
    };
    assert_eq!(
        serde_json::to_string(&response).unwrap(),
        r#"{"version":1,"id":4,"result":{}}"#
    );
}

#[test]
fn analysis_page_wire_shape_is_stable() {
    let page = Page {
        items: vec![json!({"address": "0x401000"})],
        next_offset: Some(256),
    };
    assert_eq!(
        serde_json::to_string(&page).unwrap(),
        r#"{"items":[{"address":"0x401000"}],"next_offset":256}"#
    );
    let last = Page {
        items: Vec::<serde_json::Value>::new(),
        next_offset: None,
    };
    assert_eq!(
        serde_json::to_string(&last).unwrap(),
        r#"{"items":[],"next_offset":null}"#
    );
}
