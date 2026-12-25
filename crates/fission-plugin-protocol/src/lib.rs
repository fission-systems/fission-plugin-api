//! Versioned wire types. No dependency on Fission internals.
//!
//! # Example
//! ```
//! use fission_plugin_protocol::{
//!     address, codes, negotiate_protocol, parse_address, Error, VersionRange,
//! };
//!
//! assert_eq!(parse_address(&address(0x401000)).unwrap(), 0x401000);
//! let version = negotiate_protocol(&VersionRange { min: 1, max: 1 }, 1, 1).unwrap();
//! assert_eq!(version, 1);
//! assert_eq!(Error::new("future_code", "newer peer").normalized().code, codes::BACKEND);
//! ```
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub mod debug;

/// The v0 protocol version. Kept as `VERSION` for existing v0 callers.
pub const VERSION_V0: u32 = 0;
pub const VERSION: u32 = VERSION_V0;
pub const VERSION_V1: u32 = 1;
pub const DEFAULT_MAX_FRAME_BYTES: u32 = 1 << 20;
pub const MAX_FRAME_BYTES_CEILING: u32 = 16 << 20;
pub const MAX_READ: usize = 1 << 20;
pub const MAX_DISASM: u64 = 4096;

pub mod codes {
    // v0
    pub const VERSION_MISMATCH: &str = "version_mismatch";
    pub const INVALID_PARAMS: &str = "invalid_params";
    pub const UNMAPPED: &str = "unmapped";
    pub const NOT_FOUND: &str = "not_found";
    pub const ANALYSIS_FAILED: &str = "analysis_failed";
    pub const TIMEOUT: &str = "timeout";
    pub const UNSUPPORTED: &str = "unsupported";
    pub const BACKEND: &str = "backend";
    pub const TRANSPORT: &str = "transport";
    // v1
    pub const CANCELLED: &str = "cancelled";
    pub const PERMISSION_DENIED: &str = "permission_denied";
    pub const RESOURCE_EXHAUSTED: &str = "resource_exhausted";
    pub const BAD_STATE: &str = "bad_state";
    pub const TARGET: &str = "target";

    pub const ALL: &[&str] = &[
        VERSION_MISMATCH,
        INVALID_PARAMS,
        UNMAPPED,
        NOT_FOUND,
        ANALYSIS_FAILED,
        TIMEOUT,
        UNSUPPORTED,
        BACKEND,
        TRANSPORT,
        CANCELLED,
        PERMISSION_DENIED,
        RESOURCE_EXHAUSTED,
        BAD_STATE,
        TARGET,
    ];

    /// Callers must tolerate unknown error codes and treat them as `backend`.
    pub fn normalize(code: &str) -> &str {
        if ALL.contains(&code) {
            code
        } else {
            BACKEND
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub version: u32,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// A v1 notification has no `id` and expects no response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    pub version: u32,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Error {
    pub code: String,
    pub message: String,
    /// Structured detail. Omitted from the wire when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl Error {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// Normalize an error from the wire: an unknown code becomes `backend`.
    pub fn normalized(mut self) -> Self {
        if !codes::ALL.contains(&self.code.as_str()) {
            self.code = codes::BACKEND.into();
        }
        self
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
        Self {
            address,
            name,
            size,
            name_is_generic,
        }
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
    /// Explicit byte order (`little` or `big`) when the engine reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<String>,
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

/// v0 `hello` result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub capabilities: Vec<String>,
    pub backend: String,
}

/// Inclusive protocol version range in a v1 `hello`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionRange {
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceRef {
    pub namespace: String,
    pub versions: Vec<u32>,
}

fn default_max_frame_bytes() -> u32 {
    DEFAULT_MAX_FRAME_BYTES
}

fn default_max_in_flight() -> u32 {
    1
}

/// The most each side will accept. The effective cap in a direction is the
/// receiver's value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Limits {
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: u32,
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame_bytes: default_max_frame_bytes(),
            max_in_flight: default_max_in_flight(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HelloParams {
    pub protocol: VersionRange,
    pub peer: Peer,
    #[serde(default)]
    pub wants: Vec<NamespaceRef>,
    #[serde(default)]
    pub offers: Vec<NamespaceRef>,
    #[serde(default)]
    pub limits: Limits,
}

impl HelloParams {
    pub fn new(peer: Peer, wants: Vec<NamespaceRef>) -> Self {
        Self {
            protocol: VersionRange {
                min: VERSION_V1,
                max: VERSION_V1,
            },
            peer,
            wants,
            offers: Vec::new(),
            limits: Limits::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NamespaceInfo {
    pub name: String,
    pub version: u32,
    pub methods: Vec<String>,
    #[serde(default)]
    pub notifications: Vec<String>,
    #[serde(default)]
    pub features: BTreeMap<String, Value>,
}

/// v1 `hello` result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HelloV1Result {
    pub protocol: u32,
    pub peer: Peer,
    pub namespaces: Vec<NamespaceInfo>,
    pub capabilities: Vec<String>,
    pub limits: Limits,
}

/// One page of a potentially large analysis list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Offset of the next page, or `None` when this is the last page.
    #[serde(default)]
    pub next_offset: Option<u64>,
}

pub const EDIT_NAMESPACE: &str = "edit";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditBeginParams {
    #[serde(default)]
    pub base_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditBeginResult {
    pub transaction: u64,
    pub base_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditSetNameParams {
    pub transaction: u64,
    pub address: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditSetAnnotationParams {
    pub transaction: u64,
    pub address: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditSetTypeParams {
    pub transaction: u64,
    pub address: String,
    pub type_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EditTransactionParams {
    pub transaction: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditCommitResult {
    pub revision: u64,
    pub changes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditSnapshot {
    pub revision: u64,
    pub names: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub types: BTreeMap<String, String>,
}

/// Pick the highest protocol version both sides support.
pub fn negotiate_protocol(
    range: &VersionRange,
    supported_min: u32,
    supported_max: u32,
) -> Result<u32, Error> {
    if range.min == 0 || range.min > range.max {
        return Err(Error::new(
            codes::INVALID_PARAMS,
            "invalid protocol version range",
        ));
    }
    if supported_min > supported_max {
        return Err(Error::new(
            codes::VERSION_MISMATCH,
            "no protocol version is supported",
        ));
    }
    let low = range.min.max(supported_min);
    let high = range.max.min(supported_max);
    if low > high {
        return Err(Error::new(
            codes::VERSION_MISMATCH,
            format!(
                "protocol versions {}..={} are not supported",
                range.min, range.max
            ),
        ));
    }
    Ok(high)
}

/// Find a namespace at an exact major version in a v1 `hello` result.
pub fn find_namespace<'a>(
    namespaces: &'a [NamespaceInfo],
    name: &str,
    version: u32,
) -> Option<&'a NamespaceInfo> {
    namespaces
        .iter()
        .find(|n| n.name == name && n.version == version)
}

pub fn address(n: u64) -> String {
    format!("0x{n:x}")
}

pub fn parse_address(s: &str) -> Result<u64, Error> {
    let n = s
        .strip_prefix("0x")
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| Error::new("invalid_params", "expected hexadecimal u64 address"))?;
    if address(n) != s {
        return Err(Error::new(
            "invalid_params",
            "address must be canonical lowercase hex",
        ));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn address_roundtrip() {
        for n in [0, 0x1000, u64::MAX] {
            assert_eq!(parse_address(&address(n)).unwrap(), n);
        }
        for s in ["123", "0x01", "0xA", "0x10000000000000000"] {
            assert!(parse_address(s).is_err());
        }
    }

    #[test]
    fn error_data_is_optional_on_the_wire() {
        let plain = serde_json::to_value(Error::new("timeout", "late")).unwrap();
        assert_eq!(plain, json!({"code": "timeout", "message": "late"}));
        let detailed = serde_json::to_value(
            Error::new("resource_exhausted", "too large").with_data(json!({"frame_bytes": 2})),
        )
        .unwrap();
        assert_eq!(detailed["data"]["frame_bytes"], 2);
        let decoded: Error = serde_json::from_value(plain).unwrap();
        assert_eq!(decoded.data, None);
    }

    #[test]
    fn unknown_error_code_is_tolerated_as_backend() {
        let unknown = Error::new("future_code", "from a later peer").normalized();
        assert_eq!(unknown.code, codes::BACKEND);
        assert_eq!(unknown.message, "from a later peer");
        assert_eq!(codes::normalize("cancelled"), "cancelled");
        assert_eq!(codes::normalize("not_a_code"), "backend");
    }

    #[test]
    fn notification_has_no_id() {
        let text = r#"{"version":1,"method":"$/log","params":{"level":"info","message":"hi"}}"#;
        let notification: Notification = serde_json::from_str(text).unwrap();
        assert_eq!(notification.method, "$/log");
        let value = serde_json::to_value(&notification).unwrap();
        assert!(value.get("id").is_none());
    }

    #[test]
    fn hello_v1_roundtrip() {
        let params = HelloParams::new(
            Peer {
                name: "fission_cli".into(),
                version: "1.0.0".into(),
            },
            vec![NamespaceRef {
                namespace: "analysis".into(),
                versions: vec![1],
            }],
        );
        let text = serde_json::to_string(&params).unwrap();
        let decoded: HelloParams = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded, params);

        let result = HelloV1Result {
            protocol: 1,
            peer: Peer {
                name: "fixture".into(),
                version: "0.1.0".into(),
            },
            namespaces: vec![NamespaceInfo {
                name: "analysis".into(),
                version: 1,
                methods: vec!["functions.list".into()],
                notifications: vec![],
                features: BTreeMap::new(),
            }],
            capabilities: vec!["functions.list".into()],
            limits: Limits::default(),
        };
        let value = serde_json::to_value(&result).unwrap();
        let decoded: HelloV1Result = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, result);
        assert!(find_namespace(&decoded.namespaces, "analysis", 1).is_some());
        assert!(find_namespace(&decoded.namespaces, "analysis", 2).is_none());
    }

    #[test]
    fn callers_ignore_unknown_result_fields() {
        let value = json!({
            "protocol": 1,
            "peer": {"name": "x", "version": "1", "future": true},
            "namespaces": [{"name": "analysis", "version": 1,
                            "methods": ["functions.list"], "future": 1}],
            "capabilities": ["functions.list"],
            "limits": {"max_frame_bytes": 1048576, "max_in_flight": 1, "future": 1},
            "future": "ignored"
        });
        let decoded: HelloV1Result = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.protocol, 1);
    }

    #[test]
    fn hello_rejects_unknown_fields() {
        let bad = json!({
            "protocol": {"min": 1, "max": 1},
            "peer": {"name": "x", "version": "1"},
            "future": true
        });
        assert!(serde_json::from_value::<HelloParams>(bad).is_err());
    }

    #[test]
    fn protocol_negotiation_picks_the_highest_common_version() {
        let one = VersionRange { min: 1, max: 1 };
        assert_eq!(negotiate_protocol(&one, 1, 1).unwrap(), 1);
        let wide = VersionRange { min: 1, max: 3 };
        assert_eq!(negotiate_protocol(&wide, 1, 2).unwrap(), 2);
        let newer = VersionRange { min: 2, max: 2 };
        assert_eq!(
            negotiate_protocol(&newer, 1, 1).unwrap_err().code,
            "version_mismatch"
        );
        let invalid = VersionRange { min: 0, max: 1 };
        assert_eq!(
            negotiate_protocol(&invalid, 1, 1).unwrap_err().code,
            "invalid_params"
        );
    }
}
