mod common;

use common::Sink;
use fission_plugin_sdk::Client;
use std::io::Cursor;

const FUNCTIONS_RESPONSE: &[u8] = b"{\"version\":0,\"id\":0,\"result\":[]}\n";
const READ_RESPONSE: &[u8] = b"{\"version\":0,\"id\":0,\"result\":[1,2,3,4]}\n";

fn main() {
    common::time("functions.list empty call", 50_000, || {
        let mut client = Client::new(Cursor::new(FUNCTIONS_RESPONSE), Sink);
        client.functions().unwrap()
    });
    common::time("memory.read 4-byte call", 50_000, || {
        let mut client = Client::new(Cursor::new(READ_RESPONSE), Sink);
        client
            .call(
                "memory.read",
                serde_json::json!({"address": "0x401000", "size": 4}),
            )
            .unwrap()
    });
    common::time("Client::new", 200_000, || {
        Client::new(Cursor::new(FUNCTIONS_RESPONSE), Sink)
    });
}
