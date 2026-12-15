mod common;

use fission_plugin_host::fission::{contract_data, parse_functions};
use serde_json::{json, Value};

fn list_envelope(count: usize) -> Vec<u8> {
    let rows: Vec<Value> = (0..count)
        .map(|index| {
            json!({
                "address": format!("0x{:x}", 0x401000 + index * 0x10),
                "name": format!("fn_{index}"),
                "size": 16,
                "name_is_generic": false
            })
        })
        .collect();
    serde_json::to_vec(&json!({
        "contract": "fission-cli/1",
        "schema_version": 1,
        "ok": true,
        "data": rows
    }))
    .unwrap()
}

fn main() {
    for count in [10usize, 100, 1000, 5000] {
        let envelope = list_envelope(count);
        let iters = match count {
            0..=100 => 1000,
            101..=1000 => 100,
            _ => 20,
        };
        common::time_scaled("parse_functions envelope", count, iters, || {
            let value: Value = serde_json::from_slice(&envelope).unwrap();
            let data = contract_data(value).unwrap();
            parse_functions(data).unwrap()
        });
    }
}
