//! Out-of-process RFC 0001 `debug/1` provider wrapping Windows `DbgEng`.
//!
//! All `debug/1` protocol handling, state checks (`bad_state`), hex encoding,
//! and unit tests run on every OS through [`DebugTargetBackend`]. On Windows,
//! [`dbgeng::DbgEngBackend`] attaches via `IDebugClient` / `IDebugControl` /
//! `IDebugDataSpaces` / `IDebugRegisters` / `IDebugSymbols` /
//! `IDebugSystemObjects`; on other hosts [`stub::UnsupportedBackend`] fails
//! closed with `codes::UNSUPPORTED`.

use fission_plugin_protocol::{
    address, codes, negotiate_protocol, parse_address, Error, HelloParams, HelloV1Result, Limits,
    NamespaceInfo, Notification, Outcome, Peer, Request, Response, DEFAULT_MAX_FRAME_BYTES,
    MAX_READ, VERSION_V1,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[cfg(target_os = "windows")]
pub mod dbgeng;
#[cfg(not(target_os = "windows"))]
pub mod stub;

pub const DEBUG_NAMESPACE: &str = "debug";
pub const DEBUG_NAMESPACE_VERSION: u32 = 1;
pub const PROVIDER_NAME: &str = "fission-provider-windbg";

pub const DEBUG_METHODS: &[&str] = &[
    "debug.attach",
    "debug.detach",
    "debug.contexts.list",
    "debug.registers.read",
    "debug.registers.write",
    "debug.memory.read",
    "debug.memory.write",
    "debug.breakpoint.set",
    "debug.breakpoint.remove",
    "debug.breakpoint.list",
    "debug.step",
    "debug.continue",
    "debug.interrupt",
    "debug.modules.list",
];

pub const DEBUG_NOTIFICATIONS: &[&str] = &["debug.stopped"];

/// Target memory address space (`virtual` default, `physical` optional).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySpace {
    #[default]
    Virtual,
    Physical,
}

/// Execution context (thread for a user process, CPU for a kernel target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugContext {
    pub id: u64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One register read result (`name` is the SLEIGH register name for `language_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterValue {
    pub name: String,
    pub bits: u32,
    pub value: String,
}

/// One loaded image or kernel module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleEntry {
    pub name: String,
    pub base: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Breakpoint descriptor returned by `debug.breakpoint.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointInfo {
    pub id: u64,
    pub address: String,
    pub kind: String,
    pub enabled: bool,
}

/// Parameters for `debug.breakpoint.set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakpointRequest {
    pub address: u64,
    pub kind: String,
    pub access: Option<String>,
    pub size: Option<u32>,
    pub space: MemorySpace,
}

/// Stop payload shared by `debug.attach`, `debug.step`, and `debug.stopped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopInfo {
    pub reason: String,
    pub context: u64,
    pub pc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakpoint: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
}

/// Result returned by [`DebugTargetBackend::attach`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachInfo {
    pub arch: String,
    pub language_id: String,
    pub contexts: Vec<DebugContext>,
    pub stop: StopInfo,
}

/// Trait implemented by Windows `DbgEng`, non-Windows stub, and fake test backends.
pub trait DebugTargetBackend {
    fn attach(&mut self, target: &Value) -> Result<AttachInfo, Error>;
    fn detach(&mut self) -> Result<(), Error>;
    fn list_contexts(&mut self) -> Result<Vec<DebugContext>, Error>;
    fn read_registers(
        &mut self,
        context: u64,
        names: Option<&[String]>,
    ) -> Result<Vec<RegisterValue>, Error>;
    fn write_register(&mut self, context: u64, name: &str, value_hex: &str) -> Result<(), Error>;
    fn read_memory(
        &mut self,
        address: u64,
        size: usize,
        space: MemorySpace,
        context: Option<u64>,
    ) -> Result<Vec<u8>, Error>;
    fn write_memory(
        &mut self,
        address: u64,
        bytes: &[u8],
        space: MemorySpace,
        context: Option<u64>,
    ) -> Result<(), Error>;
    fn set_breakpoint(&mut self, req: BreakpointRequest) -> Result<u64, Error>;
    fn remove_breakpoint(&mut self, id: u64) -> Result<(), Error>;
    fn list_breakpoints(&mut self) -> Result<Vec<BreakpointInfo>, Error>;
    fn step(&mut self, context: u64, over: bool) -> Result<StopInfo, Error>;
    fn continue_exec(&mut self, context: Option<u64>) -> Result<Option<StopInfo>, Error>;
    fn interrupt(&mut self) -> Result<Option<StopInfo>, Error>;
    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, Error>;

    /// Advertised `debug/1` feature map included in `hello`.
    fn features(&self) -> BTreeMap<String, Value> {
        let mut features = BTreeMap::new();
        features.insert("max_read".into(), json!(MAX_READ));
        features.insert("partial_reads".into(), json!(false));
        features.insert("detach_keeps_stopped".into(), json!(false));
        features.insert("step_over".into(), json!(true));
        features.insert("spaces".into(), json!(["virtual", "physical"]));
        features
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionState {
    AwaitingHello,
    Detached,
    Stopped,
    Running,
}

/// Output of handling one incoming RFC 0001 request.
#[derive(Debug, Clone)]
pub struct DispatchResult {
    pub response: Response,
    pub notifications: Vec<Notification>,
    pub close_after_response: bool,
}

/// RFC 0001 v1 `debug/1` provider state machine and dispatcher.
pub struct DebugProvider<B> {
    backend: B,
    state: SessionState,
}

impl<B: DebugTargetBackend> DebugProvider<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            state: SessionState::AwaitingHello,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Handle one decoded request frame and return its response plus any
    /// follow-up notifications (`debug.stopped`).
    pub fn handle_request(&mut self, req: &Request) -> DispatchResult {
        if req.version != VERSION_V1 {
            return self.err(
                req.id,
                Error::new(
                    codes::VERSION_MISMATCH,
                    format!(
                        "{PROVIDER_NAME} speaks protocol version {VERSION_V1}, got {}",
                        req.version
                    ),
                ),
                self.state == SessionState::AwaitingHello,
            );
        }

        if self.state == SessionState::AwaitingHello {
            if req.method != "hello" {
                return self.err(
                    req.id,
                    Error::new(
                        codes::INVALID_PARAMS,
                        "first request on a v1 connection must be `hello`",
                    ),
                    true,
                );
            }
            return match self.handle_hello(&req.params) {
                Ok(result) => {
                    self.state = SessionState::Detached;
                    DispatchResult {
                        response: Response {
                            version: VERSION_V1,
                            id: req.id,
                            outcome: Outcome::Ok { result },
                        },
                        notifications: Vec::new(),
                        close_after_response: false,
                    }
                }
                Err(error) => self.err(req.id, error, true),
            };
        }

        let mut notifications = Vec::new();
        let outcome = match req.method.as_str() {
            "debug.attach" => self.handle_attach(&req.params),
            "debug.detach" => self.handle_detach(),
            "debug.contexts.list" => self.require_stopped().and_then(|()| {
                self.backend
                    .list_contexts()
                    .and_then(|v| serde_json::to_value(v).map_err(ser_err))
            }),
            "debug.registers.read" => self.handle_registers_read(&req.params),
            "debug.registers.write" => self.handle_registers_write(&req.params),
            "debug.memory.read" => self.handle_memory_read(&req.params),
            "debug.memory.write" => self.handle_memory_write(&req.params),
            "debug.breakpoint.set" => self.handle_bp_set(&req.params),
            "debug.breakpoint.remove" => self.handle_bp_remove(&req.params),
            "debug.breakpoint.list" => self.require_attached().and_then(|()| {
                self.backend
                    .list_breakpoints()
                    .and_then(|v| serde_json::to_value(v).map_err(ser_err))
            }),
            "debug.step" => self.handle_step(&req.params),
            "debug.continue" => self.handle_continue(&req.params, &mut notifications),
            "debug.interrupt" => self.handle_interrupt(&mut notifications),
            "debug.modules.list" => self.require_stopped().and_then(|()| {
                self.backend
                    .list_modules()
                    .and_then(|v| serde_json::to_value(v).map_err(ser_err))
            }),
            "$/cancel" => Ok(json!({})),
            other => Err(Error::new(
                codes::UNSUPPORTED,
                format!("unknown debug/1 method `{other}`"),
            )),
        };

        let response = match outcome {
            Ok(result) => Response {
                version: VERSION_V1,
                id: req.id,
                outcome: Outcome::Ok { result },
            },
            Err(error) => Response {
                version: VERSION_V1,
                id: req.id,
                outcome: Outcome::Err { error },
            },
        };
        DispatchResult {
            response,
            notifications,
            close_after_response: false,
        }
    }

    fn handle_hello(&self, params: &Value) -> Result<Value, Error> {
        let hello: HelloParams = serde_json::from_value(params.clone())
            .map_err(|e| Error::new(codes::INVALID_PARAMS, format!("invalid hello: {e}")))?;
        let protocol = negotiate_protocol(&hello.protocol, VERSION_V1, VERSION_V1)?;
        let result = HelloV1Result {
            protocol,
            peer: Peer {
                name: PROVIDER_NAME.into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            namespaces: vec![NamespaceInfo {
                name: DEBUG_NAMESPACE.into(),
                version: DEBUG_NAMESPACE_VERSION,
                methods: DEBUG_METHODS.iter().map(|s| (*s).to_string()).collect(),
                notifications: DEBUG_NOTIFICATIONS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                features: self.backend.features(),
            }],
            capabilities: vec!["debug/1".into()],
            limits: Limits {
                max_frame_bytes: hello.limits.max_frame_bytes.min(DEFAULT_MAX_FRAME_BYTES),
                max_in_flight: 1,
            },
        };
        serde_json::to_value(result).map_err(ser_err)
    }

    fn handle_attach(&mut self, params: &Value) -> Result<Value, Error> {
        if self.state != SessionState::Detached {
            return Err(Error::new(codes::BAD_STATE, "target is already attached"));
        }
        let target = params
            .get("target")
            .ok_or_else(|| Error::new(codes::INVALID_PARAMS, "missing `target` object"))?;
        let kind = target
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(codes::INVALID_PARAMS, "missing `target.kind` string"))?;
        if kind.is_empty() {
            return Err(Error::new(
                codes::INVALID_PARAMS,
                "`target.kind` must not be empty",
            ));
        }
        let info = self.backend.attach(target)?;
        self.state = SessionState::Stopped;
        serde_json::to_value(info).map_err(ser_err)
    }

    fn handle_detach(&mut self) -> Result<Value, Error> {
        self.require_attached()?;
        self.backend.detach()?;
        self.state = SessionState::Detached;
        Ok(json!({}))
    }

    fn handle_registers_read(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let context = required_u64(params, "context")?;
        let names = match params.get("names") {
            None | Some(Value::Null) => None,
            Some(Value::Array(arr)) => {
                let mut list = Vec::with_capacity(arr.len());
                for item in arr {
                    let name = item.as_str().ok_or_else(|| {
                        Error::new(codes::INVALID_PARAMS, "`names` entries must be strings")
                    })?;
                    list.push(name.to_string());
                }
                Some(list)
            }
            Some(_) => {
                return Err(Error::new(
                    codes::INVALID_PARAMS,
                    "`names` must be an array of strings",
                ));
            }
        };
        let regs = self.backend.read_registers(context, names.as_deref())?;
        serde_json::to_value(regs).map_err(ser_err)
    }

    fn handle_registers_write(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let context = required_u64(params, "context")?;
        let name = required_str(params, "name")?;
        let value = required_str(params, "value")?;
        // Validate canonical hex value before calling backend.
        let _ = parse_address(value)?;
        self.backend.write_register(context, name, value)?;
        Ok(json!({}))
    }

    fn handle_memory_read(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let addr = required_address(params, "address")?;
        let size = required_u64(params, "size")?;
        if size as usize > MAX_READ {
            return Err(Error::new(
                codes::RESOURCE_EXHAUSTED,
                format!("requested {size} bytes exceeds max_read ({MAX_READ})"),
            ));
        }
        let space = parse_space(params)?;
        let context = optional_u64(params, "context")?;
        let bytes = self
            .backend
            .read_memory(addr, size as usize, space, context)?;
        if bytes.len() != size as usize {
            return Err(Error::new(
                codes::UNMAPPED,
                format!(
                    "short read at {}: requested {size} bytes, got {}",
                    address(addr),
                    bytes.len()
                ),
            ));
        }
        Ok(json!({
            "address": address(addr),
            "bytes": encode_hex(&bytes),
        }))
    }

    fn handle_memory_write(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let addr = required_address(params, "address")?;
        let bytes_hex = required_str(params, "bytes")?;
        let bytes = decode_hex_strict(bytes_hex)?;
        let space = parse_space(params)?;
        let context = optional_u64(params, "context")?;
        self.backend.write_memory(addr, &bytes, space, context)?;
        Ok(json!({}))
    }

    fn handle_bp_set(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_attached()?;
        let addr = required_address(params, "address")?;
        let kind = required_str(params, "kind")?.to_string();
        if !matches!(kind.as_str(), "software" | "hardware" | "watch") {
            return Err(Error::new(
                codes::INVALID_PARAMS,
                format!("unsupported breakpoint kind `{kind}`"),
            ));
        }
        let access = match params.get("access") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if matches!(s.as_str(), "r" | "w" | "rw") => Some(s.clone()),
            Some(_) => {
                return Err(Error::new(
                    codes::INVALID_PARAMS,
                    "`access` must be one of `r`, `w`, or `rw`",
                ));
            }
        };
        let size = optional_u64(params, "size")?
            .map(|n| {
                u32::try_from(n).map_err(|_| Error::new(codes::INVALID_PARAMS, "size overflow"))
            })
            .transpose()?;
        let space = parse_space(params)?;
        let id = self.backend.set_breakpoint(BreakpointRequest {
            address: addr,
            kind,
            access,
            size,
            space,
        })?;
        Ok(json!({ "id": id }))
    }

    fn handle_bp_remove(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_attached()?;
        let id = required_u64(params, "id")?;
        self.backend.remove_breakpoint(id)?;
        Ok(json!({}))
    }

    fn handle_step(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let context = required_u64(params, "context")?;
        let over = params.get("over").and_then(Value::as_bool).unwrap_or(false);
        let stop = self.backend.step(context, over)?;
        if stop.reason == "exited" || stop.reason == "detached" {
            self.state = SessionState::Detached;
        } else {
            self.state = SessionState::Stopped;
        }
        serde_json::to_value(stop).map_err(ser_err)
    }

    fn handle_continue(
        &mut self,
        params: &Value,
        notifications: &mut Vec<Notification>,
    ) -> Result<Value, Error> {
        self.require_stopped()?;
        let context = optional_u64(params, "context")?;
        self.state = SessionState::Running;
        if let Some(stop) = self.backend.continue_exec(context)? {
            self.state = if matches!(stop.reason.as_str(), "exited" | "detached") {
                SessionState::Detached
            } else {
                SessionState::Stopped
            };
            notifications.push(Notification {
                version: VERSION_V1,
                method: "debug.stopped".into(),
                params: serde_json::to_value(stop).map_err(ser_err)?,
            });
        }
        Ok(json!({}))
    }

    fn handle_interrupt(&mut self, notifications: &mut Vec<Notification>) -> Result<Value, Error> {
        self.require_attached()?;
        if let Some(stop) = self.backend.interrupt()? {
            self.state = SessionState::Stopped;
            notifications.push(Notification {
                version: VERSION_V1,
                method: "debug.stopped".into(),
                params: serde_json::to_value(stop).map_err(ser_err)?,
            });
        }
        Ok(json!({}))
    }

    fn require_attached(&self) -> Result<(), Error> {
        if self.state == SessionState::Detached {
            return Err(Error::new(codes::BAD_STATE, "no target is attached"));
        }
        Ok(())
    }

    fn require_stopped(&self) -> Result<(), Error> {
        match self.state {
            SessionState::Stopped => Ok(()),
            SessionState::Detached | SessionState::AwaitingHello => {
                Err(Error::new(codes::BAD_STATE, "no target is attached"))
            }
            SessionState::Running => Err(Error::new(
                codes::BAD_STATE,
                "operation requires a stopped target",
            )),
        }
    }

    fn err(&self, id: u64, error: Error, close: bool) -> DispatchResult {
        DispatchResult {
            response: Response {
                version: VERSION_V1,
                id,
                outcome: Outcome::Err { error },
            },
            notifications: Vec::new(),
            close_after_response: close,
        }
    }
}

/// Encode bytes as canonical lowercase hex (RFC 0001 §5.1).
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode canonical lowercase hex with no whitespace (RFC 0001 §5.1).
pub fn decode_hex_strict(s: &str) -> Result<Vec<u8>, Error> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::new(
            codes::INVALID_PARAMS,
            "hex byte string must have even length",
        ));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_lower_hex(pair[0])?;
        let lo = from_lower_hex(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_lower_hex(b: u8) -> Result<u8, Error> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + (b - b'a')),
        _ => Err(Error::new(
            codes::INVALID_PARAMS,
            "bytes must be canonical lowercase hex without spaces",
        )),
    }
}

fn required_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, Error> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(codes::INVALID_PARAMS, format!("missing `{key}` string")))
}

fn required_u64(params: &Value, key: &str) -> Result<u64, Error> {
    params
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::new(codes::INVALID_PARAMS, format!("missing `{key}` integer")))
}

fn optional_u64(params: &Value, key: &str) -> Result<Option<u64>, Error> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::new(codes::INVALID_PARAMS, format!("invalid `{key}` integer"))),
        Some(_) => Err(Error::new(
            codes::INVALID_PARAMS,
            format!("`{key}` must be an integer"),
        )),
    }
}

fn required_address(params: &Value, key: &str) -> Result<u64, Error> {
    parse_address(required_str(params, key)?)
}

fn parse_space(params: &Value) -> Result<MemorySpace, Error> {
    match params.get("space") {
        None | Some(Value::Null) => Ok(MemorySpace::Virtual),
        Some(Value::String(s)) if s == "virtual" => Ok(MemorySpace::Virtual),
        Some(Value::String(s)) if s == "physical" => Ok(MemorySpace::Physical),
        Some(_) => Err(Error::new(
            codes::INVALID_PARAMS,
            "`space` must be `virtual` or `physical`",
        )),
    }
}

fn ser_err(e: serde_json::Error) -> Error {
    Error::new(codes::BACKEND, format!("serialization error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_codec_is_strict_lowercase() {
        assert_eq!(encode_hex(&[0x00, 0x48, 0xff]), "0048ff");
        assert_eq!(decode_hex_strict("0048ff").unwrap(), vec![0x00, 0x48, 0xff]);
        assert!(decode_hex_strict("48 89").is_err());
        assert!(decode_hex_strict("48FF").is_err());
        assert!(decode_hex_strict("abc").is_err());
    }
}
