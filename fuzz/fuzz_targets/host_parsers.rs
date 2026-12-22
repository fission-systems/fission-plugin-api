#![no_main]

use fission_plugin_host::fission::{
    contract_data, decode_hex, parse_decompiled, parse_disasm_function, parse_disasm_range,
    parse_functions, parse_info, parse_read, parse_sections, parse_strings, parse_symbols,
    parse_xrefs,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = decode_hex(text);
    }
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let _ = parse_functions(value.clone());
    let _ = parse_info(value.clone());
    let _ = parse_sections(value.clone());
    let _ = parse_symbols(value.clone());
    let _ = parse_strings(value.clone());
    let _ = parse_disasm_range(value.clone());
    let _ = parse_disasm_function(value.clone());
    let _ = parse_decompiled(value.clone());
    let _ = parse_xrefs(value.clone());
    let _ = parse_read(value.clone(), 0, 0);
    if let Ok(payload) = contract_data(value) {
        let _ = parse_functions(payload);
    }
});
