//! Reading Fission's published CLI contract (`fission_cli --contract v1 ...
//! --json`, contract id and payload version pinned in `fission.pin.json`).
//!
//! Every field read here is listed in docs/PROTOCOL.md, checked against a
//! real Fission release by `tests/test_fission_contract.py`, and pinned from
//! Fission's side by `crates/fission-cli/tests/integration/plugin_api_contract_cli.rs`.
use fission_plugin_protocol::{
    address, parse_address, BinaryInfo, Decompiled, Error, Function, Instruction, Section,
    StringItem, Symbol, Xref,
};
use serde::Deserialize;
use serde_json::Value;

/// The Fission release and CLI contract this host is written against.
const PIN: &str = include_str!("../../../fission.pin.json");

#[derive(Deserialize)]
struct Pin {
    contract: String,
    schema_version: u64,
}

fn pin() -> Pin {
    serde_json::from_str(PIN).expect("fission.pin.json is valid")
}

pub fn backend_error(message: impl Into<String>) -> Error {
    Error::new("backend", message)
}

fn payload<T: for<'de> Deserialize<'de>>(command: &str, data: Value) -> Result<T, Error> {
    serde_json::from_value(data)
        .map_err(|e| backend_error(format!("unexpected {command} payload: {e}")))
}

fn canonical(text: &str) -> Result<String, Error> {
    parse_address(text).map_err(|e| backend_error(e.message))?;
    Ok(text.to_string())
}

/// Check a `--contract v1` envelope and return its `data`.
///
/// An envelope from another contract or payload version is refused rather
/// than read field by field: a renamed field would otherwise surface as a
/// confusing parse error, or not at all.
pub fn contract_data(envelope: Value) -> Result<Value, Error> {
    let pin = pin();
    if envelope["contract"] != pin.contract.as_str() {
        return Err(backend_error(format!(
            "Fission CLI speaks contract {}, this host expects {}",
            envelope["contract"], pin.contract
        )));
    }
    if envelope["ok"] != true {
        let error = &envelope["error"];
        let message = error["message"]
            .as_str()
            .unwrap_or("Fission CLI failed")
            .to_string();
        return Err(match error["code"].as_str() {
            // An address no section stores bytes for.
            Some("address_unmapped") => Error::new("unmapped", message),
            // The analysis ran and produced nothing for the one item asked.
            Some("all_items_failed") => Error::new(
                "analysis_failed",
                first_item_error(&envelope["data"]).unwrap_or(message),
            ),
            Some("function_timeout") => Error::new("timeout", message),
            code => backend_error(format!("{}: {message}", code.unwrap_or("unknown"))),
        });
    }
    if envelope["schema_version"] != pin.schema_version {
        return Err(backend_error(format!(
            "Fission CLI payload schema_version {}, this host expects {}",
            envelope["schema_version"], pin.schema_version
        )));
    }
    Ok(envelope["data"].clone())
}

fn first_item_error(data: &Value) -> Option<String> {
    let rows = data.as_array().or_else(|| data["functions"].as_array())?;
    rows.iter()
        .find_map(|row| row["error"].as_str().map(str::to_string))
}

/// `list` data: an array of rows, `address` a canonical hex string.
pub fn parse_functions(data: Value) -> Result<Vec<Function>, Error> {
    #[derive(Deserialize)]
    struct Row {
        address: String,
        name: String,
        size: u64,
        /// Absent before Fission reported it (v0.6.0 and earlier); those
        /// releases leave a generated name empty instead.
        name_is_generic: Option<bool>,
    }
    let rows: Vec<Row> = payload("list", data)?;
    rows.into_iter()
        .map(|row| {
            let mut function = Function::new(canonical(&row.address)?, row.name, row.size);
            function.name_is_generic |= row.name_is_generic.unwrap_or(false);
            Ok(function)
        })
        .collect()
}

/// `hex` data. A read stops at the end of its section, so fewer bytes than
/// asked for means the range is not wholly mapped.
pub fn parse_read(data: Value, addr: u64, size: usize) -> Result<Vec<u8>, Error> {
    #[derive(Deserialize)]
    struct Read {
        address: String,
        length: usize,
        bytes: String,
    }
    let read: Read = payload("hex", data)?;
    if parse_address(&read.address).map_err(|e| backend_error(e.message))? != addr {
        return Err(backend_error("hex answered for a different address"));
    }
    let bytes = decode_hex(&read.bytes)?;
    if bytes.len() != read.length {
        return Err(backend_error("hex length disagrees with its bytes"));
    }
    if bytes.len() != size {
        return Err(Error::new("unmapped", "range is not wholly mapped"));
    }
    Ok(bytes)
}

pub fn decode_hex(text: &str) -> Result<Vec<u8>, Error> {
    let bad = || backend_error("hex bytes are not lowercase hexadecimal pairs");
    if !text.len().is_multiple_of(2) {
        return Err(bad());
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|_| bad())?;
            if pair.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(bad());
            }
            u8::from_str_radix(pair, 16).map_err(|_| bad())
        })
        .collect()
}

/// `info` data (no row selector): the whole-binary object.
pub fn parse_info(data: Value) -> Result<BinaryInfo, Error> {
    #[derive(Deserialize)]
    struct Info {
        format: String,
        arch: String,
        bits: u32,
        entry: String,
        #[serde(default = "declared")]
        entry_declared: bool,
        image_base: String,
        #[serde(default)]
        endianness: Option<String>,
    }
    fn declared() -> bool {
        true
    }
    let info: Info = payload("info", data)?;
    let entry = canonical(&info.entry)?;
    let endianness = match info.endianness.as_deref() {
        None => None,
        Some(value @ ("little" | "big")) => Some(value.to_string()),
        Some(other) => {
            return Err(backend_error(format!(
                "unexpected endianness {other:?}; expected little or big"
            )));
        }
    };
    Ok(BinaryInfo {
        format: info.format,
        arch: info.arch,
        bits: info.bits,
        // `entry` is `0x0` when the file states none; that is not an address.
        entry: info.entry_declared.then_some(entry),
        image_base: canonical(&info.image_base)?,
        endianness,
    })
}

/// `info --sections` rows.
pub fn parse_sections(data: Value) -> Result<Vec<Section>, Error> {
    #[derive(Deserialize)]
    struct Row {
        name: String,
        virtual_address: String,
        virtual_size: u64,
        file_offset: String,
        file_size: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    }
    let rows: Vec<Row> = payload("info --sections", data)?;
    rows.into_iter()
        .map(|r| {
            Ok(Section {
                name: r.name,
                address: canonical(&r.virtual_address)?,
                size: r.virtual_size,
                file_offset: canonical(&r.file_offset)?,
                file_size: r.file_size,
                readable: r.readable,
                writable: r.writable,
                executable: r.executable,
            })
        })
        .collect()
}

/// `info --imports` / `info --exports` rows.
pub fn parse_symbols(data: Value) -> Result<Vec<Symbol>, Error> {
    #[derive(Deserialize)]
    struct Row {
        address: String,
        name: String,
        kind: String,
        external_library: Option<String>,
    }
    let rows: Vec<Row> = payload("info --imports/--exports", data)?;
    rows.into_iter()
        .map(|r| {
            Ok(Symbol {
                address: canonical(&r.address)?,
                name: r.name,
                kind: r.kind,
                library: r.external_library,
            })
        })
        .collect()
}

/// `strings` data, the default flat list.
pub fn parse_strings(data: Value) -> Result<Vec<StringItem>, Error> {
    #[derive(Deserialize)]
    struct Row {
        string: String,
        file_offset: String,
        #[serde(default)]
        address: Option<String>,
        // Required by the schema, but Fission releases up to v0.6.0 drop
        // the key for a string outside every section.
        #[serde(default)]
        section: Option<String>,
    }
    let rows: Vec<Row> = payload("strings", data)?;
    rows.into_iter()
        .map(|r| {
            Ok(StringItem {
                address: r.address.as_deref().map(canonical).transpose()?,
                file_offset: canonical(&r.file_offset)?,
                section: r.section,
                value: r.string,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct InstructionRow {
    address: String,
    /// Space-separated lowercase hex pairs.
    bytes: String,
    instruction: String,
}

fn instruction(row: InstructionRow) -> Result<Instruction, Error> {
    let bytes = decode_hex(&row.bytes.split(' ').collect::<String>())?;
    Ok(Instruction {
        address: canonical(&row.address)?,
        bytes,
        text: row.instruction,
    })
}

/// `disasm --addr A -n N` data: an array of instruction rows.
pub fn parse_disasm_range(data: Value) -> Result<Vec<Instruction>, Error> {
    let rows: Vec<InstructionRow> = payload("disasm", data)?;
    rows.into_iter().map(instruction).collect()
}

/// `disasm --function --addr A` data: the entry of the function `disasm`
/// chose, and its instructions.
///
/// `function.size` is not read: it is a decimal string, or prose such as
/// `unknown (stopped at RET)` when discovery found no extent. The function's
/// name and size come from the session's `list`, the one function list every
/// method answers from.
pub fn parse_disasm_function(data: Value) -> Result<(String, Vec<Instruction>), Error> {
    #[derive(Deserialize)]
    struct Head {
        address: String,
    }
    #[derive(Deserialize)]
    struct Body {
        function: Head,
        instructions: Vec<InstructionRow>,
    }
    let body: Body = payload("disasm --function", data)?;
    Ok((
        canonical(&body.function.address)?,
        body.instructions
            .into_iter()
            .map(instruction)
            .collect::<Result<_, _>>()?,
    ))
}

/// `decomp --addr A` data: one row with `code`, or with `error`.
pub fn parse_decompiled(data: Value) -> Result<Decompiled, Error> {
    #[derive(Deserialize)]
    struct Row {
        address: String,
        name: String,
        code: Option<String>,
        error: Option<String>,
        code_language: Option<String>,
    }
    let mut rows: Vec<Row> = payload("decomp", data)?;
    if rows.len() != 1 {
        return Err(backend_error(format!(
            "decomp returned {} rows for one address",
            rows.len()
        )));
    }
    let row = rows.remove(0);
    let address = canonical(&row.address)?;
    match (row.code, row.error) {
        (Some(code), _) => Ok(Decompiled {
            address,
            name: row.name,
            code,
            language: row.code_language.unwrap_or_else(|| "c".into()),
        }),
        (None, Some(error)) => Err(Error::new("analysis_failed", error)),
        (None, None) => Err(backend_error("decomp row has neither code nor error")),
    }
}

/// `xrefs` data. Unlike every other payload, its addresses are JSON integers.
pub fn parse_xrefs(data: Value) -> Result<Vec<Xref>, Error> {
    #[derive(Deserialize)]
    struct Instruction {
        enclosing_function: Option<u64>,
    }
    #[derive(Deserialize)]
    struct Category {
        instruction: Option<Instruction>,
        data: Option<Value>,
        loader_metadata: Option<Value>,
    }
    #[derive(Deserialize)]
    struct Source {
        address: u64,
        #[serde(default)]
        category: Option<Category>,
    }
    #[derive(Deserialize)]
    struct Target {
        // `null` for a symbol-only relocation; releases up to v0.6.0 drop
        // the key instead.
        #[serde(default)]
        address: Option<u64>,
    }
    #[derive(Deserialize)]
    struct Row {
        kind: String,
        source: Source,
        target: Target,
    }
    #[derive(Deserialize)]
    struct Index {
        refs: Vec<Row>,
    }
    let index: Index = payload("xrefs", data)?;
    Ok(index
        .refs
        .into_iter()
        .map(|r| {
            let category = r.source.category;
            let origin = match &category {
                Some(Category {
                    instruction: Some(_),
                    ..
                }) => "instruction",
                Some(Category { data: Some(_), .. }) => "data",
                Some(Category {
                    loader_metadata: Some(_),
                    ..
                }) => "loader_metadata",
                _ => "unknown",
            };
            Xref {
                from: address(r.source.address),
                to: r.target.address.map(address),
                kind: r.kind,
                origin: origin.into(),
                function: category
                    .and_then(|c| c.instruction)
                    .and_then(|i| i.enclosing_function)
                    .map(address),
            }
        })
        .collect())
}

/// Envelopes recorded from a real `fission_cli` (trimmed), so the parsing is
/// checked without one. `tests/test_fission_contract.py` checks the live CLI.
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn recorded(name: &str) -> Value {
        let path = format!(
            "{}/../../fixtures/fission-cli/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&fs::read_to_string(&path).expect(&path))
            .expect("recorded envelope is JSON")
    }

    fn data(name: &str) -> Value {
        contract_data(recorded(name)).unwrap()
    }

    #[test]
    fn list_rows_become_functions() {
        let functions = parse_functions(data("list")).unwrap();
        assert_eq!(functions.len(), 3);
        assert_eq!(functions[0].address, "0x103dc");
        assert_eq!(functions[0].name, "sel_zero");
        assert_eq!(functions[0].size, 12);
        assert!(!functions[0].name_is_generic);
    }

    /// Current Fission names an unnamed function `sub_<hex>` and says so;
    /// v0.6.0 leaves the name empty and says nothing.
    #[test]
    fn a_generated_name_is_marked_generic_either_way() {
        let rows = json!([
            {"address": "0x1001550", "name": "sub_1001550", "size": 139, "name_is_generic": true},
            {"address": "0x1001514", "name": "_start", "size": 0, "name_is_generic": false},
            {"address": "0x1001600", "name": "", "size": 16},
            {"address": "0x1001700", "name": "sub_1001700", "size": 16},
        ]);
        let generic: Vec<bool> = parse_functions(rows)
            .unwrap()
            .iter()
            .map(|f| f.name_is_generic)
            .collect();
        // A name that merely looks generated is not called generic without the engine's word.
        assert_eq!(generic, [true, false, true, false]);
    }

    #[test]
    fn a_whole_read_decodes() {
        let bytes = parse_read(data("hex"), 0x10414, 8).unwrap();
        assert_eq!(bytes, [0x09, 0x00, 0x40, 0x39, 0x49, 0x01, 0x00, 0x34]);
    }

    #[test]
    fn a_short_read_is_unmapped() {
        assert_eq!(
            parse_read(data("hex_short"), 0x10414, 1 << 20)
                .unwrap_err()
                .code,
            "unmapped"
        );
    }

    #[test]
    fn an_unmapped_address_error_maps_to_unmapped() {
        assert_eq!(
            contract_data(recorded("hex_address_unmapped"))
                .unwrap_err()
                .code,
            "unmapped"
        );
        // Fission releases before the `address_unmapped` code report it as
        // `unclassified`; that stays a backend error rather than a guess.
        assert_eq!(
            contract_data(recorded("hex_unmapped_unclassified"))
                .unwrap_err()
                .code,
            "backend"
        );
    }

    #[test]
    fn explicit_endianness_is_read_and_validated() {
        let mut big = recorded("info");
        big["data"]["endianness"] = json!("big");
        assert_eq!(
            parse_info(contract_data(big).unwrap())
                .unwrap()
                .endianness
                .as_deref(),
            Some("big")
        );
        let mut invalid = recorded("info");
        invalid["data"]["endianness"] = json!("middle");
        assert_eq!(
            parse_info(contract_data(invalid).unwrap())
                .unwrap_err()
                .code,
            "backend"
        );
    }

    #[test]
    fn another_contract_or_schema_version_is_refused() {
        let mut other = recorded("hex");
        other["contract"] = json!("fission-cli/2");
        assert_eq!(contract_data(other).unwrap_err().code, "backend");
        let mut newer = recorded("hex");
        newer["schema_version"] = json!(2);
        assert_eq!(contract_data(newer).unwrap_err().code, "backend");
    }

    #[test]
    fn the_old_object_shape_is_rejected() {
        let old =
            json!({"functions": [{"addr": 4096, "name": "main", "size": 2}], "analyzing": false});
        assert_eq!(parse_functions(old).unwrap_err().code, "backend");
    }

    #[test]
    fn non_canonical_hex_is_rejected() {
        assert!(decode_hex("0A").is_err());
        assert!(decode_hex("0").is_err());
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn an_undeclared_entry_is_none_not_zero() {
        let info = parse_info(data("info")).unwrap();
        assert_eq!(info.arch, "arm64");
        assert_eq!(info.bits, 64);
        assert_eq!(info.format, "ELF64");
        assert_eq!(info.entry, None);
        let mut declared = recorded("info");
        declared["data"]["entry"] = json!("0x10414");
        declared["data"]
            .as_object_mut()
            .unwrap()
            .remove("entry_declared");
        assert_eq!(
            parse_info(contract_data(declared).unwrap())
                .unwrap()
                .entry
                .as_deref(),
            Some("0x10414")
        );
    }

    #[test]
    fn sections_keep_memory_and_file_sizes_apart() {
        let sections = parse_sections(data("info_sections")).unwrap();
        let text = sections.iter().find(|s| s.name == ".text").expect(".text");
        assert_eq!(text.address, "0x103dc");
        assert!(text.executable && text.readable && !text.writable);
        let bss = sections.iter().find(|s| s.name == ".bss");
        if let Some(bss) = bss {
            assert_eq!(bss.file_size, 0);
        }
    }

    #[test]
    fn exports_carry_kind_and_library() {
        let exports = parse_symbols(data("info_exports")).unwrap();
        assert_eq!(exports.len(), 5);
        assert_eq!(exports[4].name, "count_char");
        assert_eq!(exports[4].kind, "code");
        assert_eq!(exports[4].library, None);
    }

    #[test]
    fn unmapped_strings_have_no_address() {
        let strings = parse_strings(data("strings")).unwrap();
        let mapped = strings
            .iter()
            .find(|s| s.value == "count_char")
            .expect("dynstr row");
        assert_eq!(mapped.address.as_deref(), Some("0x31a"));
        assert!(strings
            .iter()
            .any(|s| s.section.as_deref() == Some(".comment") && s.address.is_none()));
    }

    /// A header string has no section, and a symbol-only relocation no
    /// target: `null` from current Fission, a missing key from v0.6.0.
    #[test]
    fn a_missing_or_null_section_and_target_are_none() {
        let header = json!([{"file_offset": "0x34", "string": "@8"}]);
        let null_section = json!([{"file_offset": "0x34", "string": "@8", "section": null}]);
        for rows in [header, null_section] {
            assert_eq!(parse_strings(rows).unwrap()[0].section, None);
        }
        let reloc = |target: Value| {
            json!({"refs": [{"kind": "relocation", "target": target,
                "source": {"address": 16, "category": {"data": {"section": ".got"}}}}]})
        };
        for target in [
            json!({"symbol": "_init"}),
            json!({"address": null, "symbol": "_init"}),
        ] {
            assert_eq!(parse_xrefs(reloc(target)).unwrap()[0].to, None);
        }
    }

    #[test]
    fn instruction_bytes_are_decoded_from_spaced_pairs() {
        let (entry, instructions) = parse_disasm_function(data("disasm_function")).unwrap();
        assert_eq!(entry, "0x103dc");
        assert_eq!(instructions.len(), 3);
        assert_eq!(instructions[0].bytes, [0x1f, 0x00, 0x00, 0x71]);
        assert_eq!(instructions[2].text, "ret");
        // A function without a known extent: the size is prose, and unread.
        let mut no_extent = recorded("disasm_function");
        no_extent["data"]["function"]["size"] = json!("unknown (stopped at RET)");
        assert_eq!(
            parse_disasm_function(contract_data(no_extent).unwrap())
                .unwrap()
                .0,
            "0x103dc"
        );
        let window = parse_disasm_range(data("disasm_range")).unwrap();
        assert_eq!(window[1].address, "0x103e0");
    }

    #[test]
    fn decompiled_code_or_its_failure() {
        let code = parse_decompiled(data("decomp")).unwrap();
        assert_eq!(code.address, "0x103dc");
        assert_eq!(code.language, "c");
        assert!(code.code.contains("sel_zero"), "{}", code.code);
        let failed = json!([{"address": "0x103dc", "name": "sel_zero", "size": 12, "engine_used": "rust_sleigh",
            "fell_back": false, "fallback_reason": null, "error": "lift failed"}]);
        let error = parse_decompiled(failed).unwrap_err();
        assert_eq!(
            (error.code.as_str(), error.message.as_str()),
            ("analysis_failed", "lift failed")
        );
    }

    #[test]
    fn xref_integer_addresses_become_canonical_hex() {
        let xrefs = parse_xrefs(data("xrefs")).unwrap();
        let jump = xrefs
            .iter()
            .find(|x| x.kind == "conditional_jump")
            .expect("a branch");
        assert_eq!(
            (jump.from.as_str(), jump.to.as_deref()),
            ("0x10418", Some("0x10440"))
        );
        assert_eq!(jump.function.as_deref(), Some("0x10414"));
        assert_eq!(jump.origin, "instruction");
        let export = xrefs
            .iter()
            .find(|x| x.kind == "export_ref")
            .expect("an export");
        assert_eq!(
            (export.function.as_deref(), export.origin.as_str()),
            (None, "loader_metadata")
        );
        assert!(xrefs.iter().any(|x| x.origin == "data"), "a .dynsym slot");
    }
}
