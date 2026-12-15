mod common;

use fission_plugin_host::fission::{contract_data, decode_hex, parse_functions, parse_xrefs};
use serde_json::Value;

const LIST: &[u8] = include_bytes!("../../../fixtures/fission-cli/list.json");
const XREFS: &[u8] = include_bytes!("../../../fixtures/fission-cli/xrefs.json");
const HEX: &str = "4889e54883ec20488d3d00000000e80000000031c04883c4205dc3";

fn main() {
    common::time("decode_hex 27 bytes", 100_000, || decode_hex(HEX).unwrap());
    common::time("decode_hex rejects uppercase", 100_000, || {
        decode_hex("0A").unwrap_err()
    });
    common::time("recorded list contract+parse", 20_000, || {
        let envelope: Value = serde_json::from_slice(LIST).unwrap();
        let data = contract_data(envelope).unwrap();
        parse_functions(data).unwrap()
    });
    common::time("recorded xrefs contract+parse", 20_000, || {
        let envelope: Value = serde_json::from_slice(XREFS).unwrap();
        let data = contract_data(envelope).unwrap();
        parse_xrefs(data).unwrap()
    });
}
