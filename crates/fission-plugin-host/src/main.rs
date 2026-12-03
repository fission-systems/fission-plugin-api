//! Read-only reference host. Production Fission integration is a later milestone.
//!
//! The `--binary` backend speaks Fission's published CLI contract
//! (`fission_cli --contract v1 ... --json`, contract id pinned in
//! `fission.pin.json`). Every field read here is listed in docs/PROTOCOL.md
//! and checked against a real Fission release by `tests/test_fission_contract.py`.
use fission_plugin_protocol::{address, parse_address, Error, Function, Outcome, Request, Response, MAX_READ, VERSION};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{cell::OnceCell, env, fs, io::{self, BufRead, Write}, process::Command};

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

#[derive(Deserialize)]
struct Fixture {
    functions: Vec<Function>,
    base: String,
    bytes: Vec<u8>,
}

enum Backend {
    Fixture(Fixture),
    Fission { cli: String, binary: String, functions: OnceCell<Vec<Function>> },
}

fn backend_error(message: impl Into<String>) -> Error {
    Error::new("backend", message)
}

/// Check a `--contract v1` envelope and return its `data`.
///
/// An envelope from another contract or payload version is refused rather
/// than read field by field: a renamed field would otherwise surface as a
/// confusing parse error, or not at all.
fn contract_data(envelope: Value) -> Result<Value, Error> {
    let pin = pin();
    if envelope["contract"] != pin.contract.as_str() {
        return Err(backend_error(format!(
            "Fission CLI speaks contract {}, this host expects {}", envelope["contract"], pin.contract
        )));
    }
    if envelope["ok"] != true {
        let error = &envelope["error"];
        let message = error["message"].as_str().unwrap_or("Fission CLI failed").to_string();
        // Fission's stable code for an address no section stores bytes for.
        if error["code"] == "address_unmapped" {
            return Err(Error::new("unmapped", message));
        }
        return Err(backend_error(format!("{}: {message}", error["code"])));
    }
    if envelope["schema_version"] != pin.schema_version {
        return Err(backend_error(format!(
            "Fission CLI payload schema_version {}, this host expects {}",
            envelope["schema_version"], pin.schema_version
        )));
    }
    Ok(envelope["data"].clone())
}

/// `list --json` data: an array of rows, `address` a canonical hex string.
fn parse_functions(data: Value) -> Result<Vec<Function>, Error> {
    #[derive(Deserialize)]
    struct Row { address: String, name: String, size: u64 }
    let rows: Vec<Row> = serde_json::from_value(data)
        .map_err(|e| backend_error(format!("unexpected list payload: {e}")))?;
    rows.into_iter()
        .map(|row| {
            parse_address(&row.address).map_err(|e| backend_error(e.message))?;
            Ok(Function { address: row.address, name: row.name, size: row.size })
        })
        .collect()
}

/// `hex --json` data. A read stops at the end of its section, so fewer bytes
/// than asked for means the range is not wholly mapped.
fn parse_read(data: Value, addr: u64, size: usize) -> Result<Vec<u8>, Error> {
    #[derive(Deserialize)]
    struct Read { address: String, length: usize, bytes: String }
    let read: Read = serde_json::from_value(data)
        .map_err(|e| backend_error(format!("unexpected hex payload: {e}")))?;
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

fn decode_hex(text: &str) -> Result<Vec<u8>, Error> {
    let bad = || backend_error("hex bytes are not lowercase hexadecimal pairs");
    if text.len() % 2 != 0 {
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

fn read_params(req: &Request) -> Result<(u64, usize), Error> {
    let invalid = || Error::new("invalid_params", "expected address and size <= MAX_READ");
    let addr = parse_address(req.params["address"].as_str().ok_or_else(invalid)?)?;
    let size = req.params["size"].as_u64().filter(|n| *n <= MAX_READ as u64).ok_or_else(invalid)? as usize;
    Ok((addr, size))
}

impl Backend {
    fn run(&self, args: &[&str]) -> Result<Value, Error> {
        let Self::Fission { cli, binary, .. } = self else { unreachable!("CLI call on fixture backend") };
        let (command, rest) = args.split_first().expect("a command");
        let output = Command::new(cli)
            .args(["--contract", "v1", "--no-db", command, binary.as_str()])
            .args(rest)
            .arg("--json")
            .output()
            .map_err(|e| backend_error(e.to_string()))?;
        let envelope: Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| backend_error(format!("Fission CLI output is not JSON: {e}")))?;
        contract_data(envelope)
    }

    fn functions(&self) -> Result<Vec<Function>, Error> {
        match self {
            Self::Fixture(f) => Ok(f.functions.clone()),
            Self::Fission { functions, .. } => {
                // The binary does not change during a session; discover once.
                if let Some(cached) = functions.get() {
                    return Ok(cached.clone());
                }
                let found = parse_functions(self.run(&["list"])?)?;
                Ok(functions.get_or_init(|| found).clone())
            }
        }
    }

    fn read(&self, addr: u64, size: usize) -> Result<Vec<u8>, Error> {
        match self {
            Self::Fixture(f) => {
                let base = parse_address(&f.base)?;
                let unmapped = || Error::new("unmapped", "range is not wholly mapped");
                let offset = addr.checked_sub(base).and_then(|n| usize::try_from(n).ok()).ok_or_else(unmapped)?;
                let end = offset.checked_add(size).ok_or_else(unmapped)?;
                Ok(f.bytes.get(offset..end).ok_or_else(unmapped)?.to_vec())
            }
            Self::Fission { .. } => {
                if size == 0 {
                    return Ok(Vec::new());
                }
                let (addr_text, count) = (address(addr), size.to_string());
                parse_read(self.run(&["hex", "--addr", &addr_text, "--count", &count])?, addr, size)
            }
        }
    }

    fn call(&self, req: &Request) -> Result<Value, Error> {
        if req.version != VERSION {
            return Err(Error::new("version_mismatch", "only protocol v0 is supported"));
        }
        match req.method.as_str() {
            "hello" => {
                let name = match self {
                    Self::Fixture(_) => "fixture",
                    Self::Fission { .. } => "fission-cli",
                };
                Ok(json!({"backend": name, "capabilities": ["functions.list", "memory.read"]}))
            }
            "functions.list" => Ok(json!(self.functions()?)),
            "memory.read" => {
                let (addr, size) = read_params(req)?;
                Ok(json!(self.read(addr, size)?))
            }
            _ => Err(Error::new("unsupported", format!("unknown method {}", req.method))),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let backend = match args.as_slice() {
        [flag, path] if flag == "--fixture" => Backend::Fixture(serde_json::from_str(&fs::read_to_string(path)?)?),
        [flag, binary] if flag == "--binary" => Backend::Fission {
            cli: env::var("FISSION_CLI").unwrap_or_else(|_| "fission_cli".into()),
            binary: binary.clone(),
            functions: OnceCell::new(),
        },
        _ => return Err("usage: fission-plugin-host (--fixture FILE | --binary FILE)".into()),
    };
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let req: Request = serde_json::from_str(&line)?;
        let outcome = match backend.call(&req) {
            Ok(result) => Outcome::Ok { result },
            Err(error) => Outcome::Err { error },
        };
        serde_json::to_writer(&mut out, &Response { version: VERSION, id: req.id, outcome })?;
        out.write_all(b"\n")?;
        out.flush()?;
    }
    Ok(())
}

/// Envelopes recorded from a real `fission_cli` (trimmed), so the parsing is
/// checked without one. `tests/test_fission_contract.py` checks the live CLI.
#[cfg(test)]
mod tests {
    use super::*;

    fn recorded(name: &str) -> Value {
        let path = format!("{}/../../fixtures/fission-cli/{name}.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&fs::read_to_string(&path).expect(&path)).expect("recorded envelope is JSON")
    }

    #[test]
    fn list_rows_become_functions() {
        let functions = parse_functions(contract_data(recorded("list")).unwrap()).unwrap();
        assert_eq!(functions.len(), 3);
        assert_eq!(functions[0].address, "0x103dc");
        assert_eq!(functions[0].name, "sel_zero");
        assert_eq!(functions[0].size, 12);
    }

    #[test]
    fn a_whole_read_decodes() {
        let bytes = parse_read(contract_data(recorded("hex")).unwrap(), 0x10414, 8).unwrap();
        assert_eq!(bytes, [0x09, 0x00, 0x40, 0x39, 0x49, 0x01, 0x00, 0x34]);
    }

    #[test]
    fn a_short_read_is_unmapped() {
        let data = contract_data(recorded("hex_short")).unwrap();
        assert_eq!(parse_read(data, 0x10414, 1 << 20).unwrap_err().code, "unmapped");
    }

    #[test]
    fn an_unmapped_address_error_maps_to_unmapped() {
        assert_eq!(contract_data(recorded("hex_address_unmapped")).unwrap_err().code, "unmapped");
        // Fission releases before the `address_unmapped` code report it as
        // `unclassified`; that stays a backend error rather than a guess.
        assert_eq!(contract_data(recorded("hex_unmapped_unclassified")).unwrap_err().code, "backend");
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
        let old = json!({"functions": [{"addr": 4096, "name": "main", "size": 2}], "analyzing": false});
        assert_eq!(parse_functions(old).unwrap_err().code, "backend");
    }

    #[test]
    fn non_canonical_hex_is_rejected() {
        assert!(decode_hex("0A").is_err());
        assert!(decode_hex("0").is_err());
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
    }
}
