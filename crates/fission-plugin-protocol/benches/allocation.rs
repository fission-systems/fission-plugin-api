mod common;

#[path = "common/alloc.rs"]
mod alloc;

use fission_plugin_protocol::{address, Function, Request};
use serde_json::json;

#[global_allocator]
static ALLOCATOR: alloc::CountingAllocator = alloc::CountingAllocator;

fn main() {
    let request = Request {
        version: 1,
        id: 0,
        method: "hello".into(),
        params: json!({}),
    };
    let request_bytes = serde_json::to_vec(&request).unwrap();
    let functions: Vec<Function> = (0..100)
        .map(|index| Function::new(address(0x401000 + index * 0x10), format!("fn_{index}"), 16))
        .collect();
    let functions_bytes = serde_json::to_vec(&functions).unwrap();

    alloc::measure("address format", 2000, || address(0x401000));
    alloc::measure("Request encode", 2000, || {
        serde_json::to_vec(&request).unwrap()
    });
    alloc::measure("Request decode", 2000, || {
        serde_json::from_slice::<Request>(&request_bytes).unwrap()
    });
    alloc::measure("functions decode (100)", 2000, || {
        serde_json::from_slice::<Vec<Function>>(&functions_bytes).unwrap()
    });
}
