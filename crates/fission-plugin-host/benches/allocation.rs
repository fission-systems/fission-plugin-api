mod common;

#[path = "common/alloc.rs"]
mod alloc;

use fission_plugin_host::fission::{contract_data, decode_hex, parse_functions};
use serde_json::{json, Value};

#[global_allocator]
static ALLOCATOR: alloc::CountingAllocator = alloc::CountingAllocator;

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
    let hex = "4889e54883ec20488d3d00000000e80000000031c04883c4205dc3";
    let hundred = list_envelope(100);
    alloc::measure("decode_hex 27 bytes", 2000, || decode_hex(hex).unwrap());
    alloc::measure("parse_functions envelope (100)", 1000, || {
        let value: Value = serde_json::from_slice(&hundred).unwrap();
        let data = contract_data(value).unwrap();
        parse_functions(data).unwrap()
    });
}
