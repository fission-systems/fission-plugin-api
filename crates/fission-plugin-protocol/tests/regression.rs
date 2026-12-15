use fission_plugin_protocol::{codes, HelloParams, HelloV1Result, VERSION, VERSION_V0, VERSION_V1};
use serde_json::json;

#[test]
fn v0_is_still_zero_and_v1_is_one() {
    assert_eq!(VERSION, 0);
    assert_eq!(VERSION_V0, 0);
    assert_eq!(VERSION_V1, 1);
}

#[test]
fn result_readers_ignore_unknown_fields() {
    let result: HelloV1Result = serde_json::from_value(json!({
        "protocol": 1,
        "peer": {"name": "fixture", "version": "0.1.0", "future": true},
        "namespaces": [{
            "name": "analysis", "version": 1, "methods": [],
            "notifications": [], "features": {}, "future": 1
        }],
        "capabilities": [],
        "limits": {"max_frame_bytes": 1048576, "max_in_flight": 1, "future": 1},
        "future": "ignored"
    }))
    .unwrap();
    assert_eq!(result.protocol, 1);
}

#[test]
fn hello_params_reject_unknown_fields() {
    let bad = json!({
        "protocol": {"min": 1, "max": 1},
        "peer": {"name": "x", "version": "1"},
        "future": true
    });
    assert!(serde_json::from_value::<HelloParams>(bad).is_err());
}

#[test]
fn unknown_codes_still_become_backend() {
    assert_eq!(codes::normalize("future_code"), codes::BACKEND);
}
