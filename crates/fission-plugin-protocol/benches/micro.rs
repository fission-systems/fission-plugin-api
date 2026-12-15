mod common;

use fission_plugin_protocol::{
    address, codes, negotiate_protocol, parse_address, Error, Request, VersionRange,
};
use serde_json::json;

fn main() {
    let range = VersionRange { min: 1, max: 1 };
    let request = Request {
        version: 1,
        id: 0,
        method: "hello".into(),
        params: json!({}),
    };
    let encoded = serde_json::to_vec(&request).unwrap();

    common::time("parse_address canonical", 200_000, || {
        parse_address("0x401000").unwrap()
    });
    common::time("address format", 200_000, || address(0x401000));
    common::time("codes::normalize known", 200_000, || {
        codes::normalize("not_found")
    });
    common::time("codes::normalize unknown", 200_000, || {
        codes::normalize("future_code")
    });
    common::time("Error::normalized unknown", 100_000, || {
        Error::new("future_code", "newer peer").normalized()
    });
    common::time("negotiate_protocol", 200_000, || {
        negotiate_protocol(&range, 1, 1).unwrap()
    });
    common::time("Request encode", 100_000, || {
        serde_json::to_vec(&request).unwrap()
    });
    common::time("Request decode", 100_000, || {
        serde_json::from_slice::<Request>(&encoded).unwrap()
    });
}
