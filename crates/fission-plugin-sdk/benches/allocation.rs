mod common;

#[path = "common/alloc.rs"]
mod alloc;

use common::Sink;
use fission_plugin_sdk::Client;
use std::io::Cursor;

#[global_allocator]
static ALLOCATOR: alloc::CountingAllocator = alloc::CountingAllocator;

fn functions_response(count: usize) -> Vec<u8> {
    let mut line = String::from("{\"version\":0,\"id\":0,\"result\":[");
    for index in 0..count {
        if index > 0 {
            line.push(',');
        }
        line.push_str(&format!(
            "{{\"address\":\"0x{:x}\",\"name\":\"fn_{index}\",\"size\":16,\"name_is_generic\":false}}",
            0x401000 + index * 0x10
        ));
    }
    line.push_str("]}\n");
    line.into_bytes()
}

fn main() {
    let empty = b"{\"version\":0,\"id\":0,\"result\":[]}\n";
    let hundred = functions_response(100);
    alloc::measure("functions.list empty call", 2000, || {
        let mut client = Client::new(Cursor::new(&empty[..]), Sink);
        client.functions().unwrap()
    });
    alloc::measure("functions.list call (100)", 1000, || {
        let mut client = Client::new(Cursor::new(&hundred[..]), Sink);
        client.functions().unwrap()
    });
}
