//! Versioned wire types. No dependency on Fission internals.
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const VERSION: u32 = 0;
pub const MAX_READ: usize = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub version: u32,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Error {
    pub code: String,
    pub message: String,
}

impl Error {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub version: u32,
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Outcome {
    Ok { result: Value },
    Err { error: Error },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Function {
    pub address: String,
    pub name: String,
    pub size: u64,
    /// The name was made from the address alone (an engine placeholder such
    /// as `sub_401000`, or empty), not read from a symbol. Profiles replace
    /// such a name with their own tool's placeholder.
    #[serde(default)]
    pub name_is_generic: bool,
}

impl Function {
    /// A function whose `name_is_generic` follows from the name alone: true
    /// only when it is blank. For engines that do not report the fact.
    pub fn new(address: String, name: String, size: u64) -> Self {
        let name_is_generic = name.trim().is_empty();
        Self { address, name, size, name_is_generic }
    }
}

/// Whole-binary facts. `entry` is `None` when the file declares no entry
/// point (a shared object, an object file): not `0x0`, which is an address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryInfo {
    pub format: String,
    /// Fission's architecture name: `x86`, `x86_64`, `arm`, `arm64`, or the
    /// lowercase SLEIGH processor name for anything else.
    pub arch: String,
    pub bits: u32,
    pub entry: Option<String>,
    pub image_base: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub address: String,
    /// Size in memory; `file_size` can be smaller (`.bss`) or zero.
    pub size: u64,
    pub file_offset: String,
    pub file_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

/// An import or export row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Symbol {
    pub address: String,
    pub name: String,
    /// `code`, `data`, ... as Fission classifies it.
    pub kind: String,
    /// The library an import binds to, when the format records one.
    pub library: Option<String>,
}

/// A string found in the file. `address` is `None` for a string in a section
/// that is not mapped (debug info, comments): it has only a file offset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringItem {
    pub address: Option<String>,
    pub file_offset: String,
    /// `None` for bytes outside every section (an ELF or PE header).
    pub section: Option<String>,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Instruction {
    pub address: String,
    pub bytes: Vec<u8>,
    /// Fission's own assembly syntax; not IDA's, Ghidra's or radare2's.
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionDisassembly {
    pub function: Function,
    pub instructions: Vec<Instruction>,
}

/// Fission's pseudocode for one function. It is Fission's output, not
/// Hex-Rays', Ghidra's or angr's, whatever profile asks for it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decompiled {
    pub address: String,
    pub name: String,
    pub code: String,
    /// `c` unless Fission rendered another language.
    pub language: String,
}

/// One cross-reference from Fission's canonical index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Xref {
    pub from: String,
    /// `None` for a reference known only by symbol (an unresolved relocation).
    pub to: Option<String>,
    /// `call`, `jump`, `conditional_jump`, `data_read`, `data_write`,
    /// `string_ref`, `import_ref`, `export_ref`, `global_symbol`,
    /// `relocation` or `unknown`.
    pub kind: String,
    /// Where the reference was read from: `instruction`, `data` (a pointer
    /// slot or relocation in a data section), or `loader_metadata` (a
    /// symbol-table or string-table fact, not a use in the program).
    pub origin: String,
    /// The function the referencing instruction belongs to, when the
    /// reference comes from code and Fission knows it.
    pub function: Option<String>,
}

pub const MAX_DISASM: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub capabilities: Vec<String>,
    pub backend: String,
}

pub fn address(n: u64) -> String { format!("0x{n:x}") }

pub fn parse_address(s: &str) -> Result<u64, Error> {
    let n = s.strip_prefix("0x").and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| Error::new("invalid_params", "expected hexadecimal u64 address"))?;
    if address(n) != s {
        return Err(Error::new("invalid_params", "address must be canonical lowercase hex"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_roundtrip() {
        for n in [0, 0x1000, u64::MAX] {
            assert_eq!(parse_address(&address(n)).unwrap(), n);
        }
        for s in ["123", "0x01", "0xA", "0x10000000000000000"] {
            assert!(parse_address(s).is_err());
        }
    }
}
