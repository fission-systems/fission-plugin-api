#![no_main]

use fission_plugin_protocol::{
    parse_address, HelloParams, Notification, Request, Response,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<Request>(data);
    let _ = serde_json::from_slice::<Response>(data);
    let _ = serde_json::from_slice::<Notification>(data);
    let _ = serde_json::from_slice::<HelloParams>(data);
    if let Ok(value) = serde_json::from_slice::<Value>(data) {
        if let Ok(request) = serde_json::from_value::<Request>(value) {
            if let Some(text) = request.params.get("address").and_then(Value::as_str) {
                let _ = parse_address(text);
            }
        }
    }
});
