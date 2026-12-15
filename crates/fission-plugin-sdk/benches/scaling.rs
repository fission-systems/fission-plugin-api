mod common;

use common::Sink;
use fission_plugin_sdk::Client;
use std::io::Cursor;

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
    for count in [10usize, 100, 1000, 5000] {
        let response = functions_response(count);
        let iters = match count {
            0..=100 => 500,
            101..=1000 => 50,
            _ => 10,
        };
        common::time_scaled("Client functions.list", count, iters, || {
            let mut client = Client::new(Cursor::new(&response[..]), Sink);
            client.functions().unwrap()
        });
    }
}
