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
    MAX_FRAME_BYTES_CEILING, VERSION_V1,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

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

/// Largest `debug.memory.read`, advertised as `features.max_read`. Bytes are
/// hex on the wire, so a read takes twice its size in the response frame.
pub const DEBUG_MAX_READ: usize = 64 * 1024;

/// How long [`serve`] lets a running target keep a request waiting.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The parameters each method takes, or `None` for an unknown method.
fn allowed_params(method: &str) -> Option<&'static [&'static str]> {
    Some(match method {
        "debug.attach" => &["target"],
        "debug.detach"
        | "debug.contexts.list"
        | "debug.breakpoint.list"
        | "debug.interrupt"
        | "debug.modules.list"
        | "$/shutdown" => &[],
        "debug.registers.read" => &["context", "names"],
        "debug.registers.write" => &["context", "name", "value"],
        "debug.memory.read" => &["address", "size", "space", "context"],
        "debug.memory.write" => &["address", "bytes", "space", "context"],
        "debug.breakpoint.set" => &["address", "kind", "access", "size", "space"],
        "debug.breakpoint.remove" => &["id"],
        "debug.step" => &["context", "over"],
        "debug.continue" => &["context"],
        _ => return None,
    })
}

/// A callee rejects unknown parameters (RFC 0001 §5.4): a flag it silently
/// ignored would look like one it honoured.
fn check_params(method: &str, params: &Value) -> Result<(), Error> {
    let Some(allowed) = allowed_params(method) else {
        return Ok(()); // The dispatcher answers `unsupported`.
    };
    match params {
        Value::Null => Ok(()),
        Value::Object(map) => match map.keys().find(|key| !allowed.contains(&key.as_str())) {
            Some(unknown) => Err(Error::new(
                codes::INVALID_PARAMS,
                format!("unknown parameter `{unknown}` for `{method}`"),
            )),
            None => Ok(()),
        },
        _ => Err(Error::new(
            codes::INVALID_PARAMS,
            "params must be an object",
        )),
    }
}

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
    /// Step and wait for the stop. A `timeout` error means that the target
    /// still runs, and that `poll_stop` will report the stop.
    fn step(&mut self, context: u64, over: bool) -> Result<StopInfo, Error>;
    /// Let the target run, without waiting for it to stop. A backend that
    /// cannot resume just `context` answers `unsupported`.
    fn continue_exec(&mut self, context: Option<u64>) -> Result<(), Error>;
    /// Wait up to `timeout` for the running target to stop. `None` means that
    /// it still runs; an error, that it is lost. After a stop with reason
    /// `exited` or `detached` the backend must be ready for another `attach`.
    fn poll_stop(&mut self, timeout: Duration) -> Result<Option<StopInfo>, Error>;
    /// Ask the running target to stop. `poll_stop` reports the stop.
    fn interrupt(&mut self) -> Result<(), Error>;
    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, Error>;

    /// Advertised `debug/1` feature map included in `hello`.
    fn features(&self) -> BTreeMap<String, Value> {
        let mut features = BTreeMap::new();
        features.insert("max_read".into(), json!(DEBUG_MAX_READ));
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
    pub close_after_response: bool,
}

/// What to send after an incoming line or a [`DebugProvider::poll`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameResult {
    /// Newline-terminated frames to write, in order.
    pub frames: Vec<Vec<u8>>,
    pub close: bool,
}

/// RFC 0001 v1 `debug/1` provider state machine and dispatcher.
pub struct DebugProvider<B> {
    backend: B,
    state: SessionState,
    /// The most the peer accepts in one frame, from its `hello`.
    peer_max_frame_bytes: usize,
}

impl<B: DebugTargetBackend> DebugProvider<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            state: SessionState::AwaitingHello,
            peer_max_frame_bytes: MAX_FRAME_BYTES_CEILING as usize,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Handle one line from the peer: a request, or a notification, which
    /// never gets a response.
    pub fn handle_frame(&mut self, line: &str) -> FrameResult {
        if line.len() > DEFAULT_MAX_FRAME_BYTES as usize {
            return self.reject_frame(Error::new(
                codes::RESOURCE_EXHAUSTED,
                "frame exceeds max_frame_bytes",
            ));
        }
        if line.trim().is_empty() {
            return FrameResult::default();
        }
        let malformed = |error: serde_json::Error| {
            Error::new(codes::TRANSPORT, format!("malformed frame: {error}"))
        };
        let message: Value = match serde_json::from_str(line) {
            Ok(message) => message,
            Err(error) => return self.reject_frame(malformed(error)),
        };
        if message.get("method").is_some() && message.get("id").is_none() {
            // `$/cancel` is best effort, and this synchronous provider has
            // already answered every request it read. `$/log` and
            // `$/progress` are informational. All are accepted and ignored.
            let in_session = self.state != SessionState::AwaitingHello
                && message.get("version").and_then(Value::as_u64) == Some(VERSION_V1.into());
            if !in_session {
                eprintln!("{PROVIDER_NAME}: notifications need an established v1 session");
            }
            return FrameResult {
                frames: Vec::new(),
                close: !in_session,
            };
        }
        let request: Request = match serde_json::from_value(message) {
            Ok(request) => request,
            Err(error) => return self.reject_frame(malformed(error)),
        };
        let result = self.handle_request(&request);
        FrameResult {
            frames: vec![self.encode_response(&result.response)],
            close: result.close_after_response,
        }
    }

    /// Whether the target runs, so that [`poll`](Self::poll) has a stop to
    /// wait for.
    pub fn is_running(&self) -> bool {
        self.state == SessionState::Running
    }

    /// Wait up to `timeout` for a running target to stop, and announce the
    /// stop as `debug.stopped`. Does nothing unless the target runs.
    pub fn poll(&mut self, timeout: Duration) -> FrameResult {
        if !self.is_running() {
            return FrameResult::default();
        }
        match self.backend.poll_stop(timeout) {
            Ok(None) => FrameResult::default(),
            Ok(Some(stop)) => {
                self.state = state_after(&stop);
                FrameResult {
                    frames: vec![encode_frame(&Notification {
                        version: VERSION_V1,
                        method: "debug.stopped".into(),
                        params: serde_json::to_value(stop).expect("a stop serializes to JSON"),
                    })],
                    close: false,
                }
            }
            // No request is waiting for an answer, and any `debug.stopped`
            // would be invented. Only the end of the session says "no stop".
            Err(error) => {
                eprintln!("{PROVIDER_NAME}: lost the target: {}", error.message);
                FrameResult {
                    frames: Vec::new(),
                    close: true,
                }
            }
        }
    }

    /// End the session over a frame that has no usable request id.
    fn reject_frame(&self, error: Error) -> FrameResult {
        FrameResult {
            frames: vec![encode_frame(&self.err(0, error, true).response)],
            close: true,
        }
    }

    /// Encode a response, or `resource_exhausted` in its place when the peer
    /// does not accept a frame that large.
    fn encode_response(&self, response: &Response) -> Vec<u8> {
        let frame = encode_frame(response);
        let max = self.peer_max_frame_bytes;
        if frame.len() - 1 <= max {
            return frame;
        }
        let error = Error::new(
            codes::RESOURCE_EXHAUSTED,
            format!("response exceeds peer max_frame_bytes {max}"),
        );
        encode_frame(&self.err(response.id, error, false).response)
    }

    /// Handle one decoded request frame. A stop that follows it comes from
    /// [`poll`](Self::poll).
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
                        close_after_response: false,
                    }
                }
                Err(error) => self.err(req.id, error, true),
            };
        }

        if req.method == "hello" {
            let error = Error::new(codes::BAD_STATE, "hello already completed");
            return self.err(req.id, error, false);
        }
        if let Err(error) = check_params(&req.method, &req.params) {
            return self.err(req.id, error, false);
        }

        let mut close_after_response = false;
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
            "debug.breakpoint.list" => self.require_stopped().and_then(|()| {
                self.backend
                    .list_breakpoints()
                    .and_then(|v| serde_json::to_value(v).map_err(ser_err))
            }),
            "debug.step" => self.handle_step(&req.params),
            "debug.continue" => self.handle_continue(&req.params),
            "debug.interrupt" => self.handle_interrupt(),
            "debug.modules.list" => self.require_stopped().and_then(|()| {
                self.backend
                    .list_modules()
                    .and_then(|v| serde_json::to_value(v).map_err(ser_err))
            }),
            "$/shutdown" => {
                let result = self.handle_shutdown();
                close_after_response = result.is_ok();
                result
            }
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
            close_after_response,
        }
    }

    fn handle_hello(&mut self, params: &Value) -> Result<Value, Error> {
        let hello: HelloParams = serde_json::from_value(params.clone())
            .map_err(|e| Error::new(codes::INVALID_PARAMS, format!("invalid hello: {e}")))?;
        if hello.limits.max_frame_bytes == 0 || hello.limits.max_in_flight == 0 {
            return Err(Error::new(codes::INVALID_PARAMS, "limits must be positive"));
        }
        let protocol = negotiate_protocol(&hello.protocol, VERSION_V1, VERSION_V1)?;
        self.peer_max_frame_bytes = hello.limits.max_frame_bytes as usize;
        let methods: Vec<String> = DEBUG_METHODS.iter().map(|s| (*s).to_string()).collect();
        let result = HelloV1Result {
            protocol,
            peer: Peer {
                name: PROVIDER_NAME.into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            namespaces: vec![NamespaceInfo {
                name: DEBUG_NAMESPACE.into(),
                version: DEBUG_NAMESPACE_VERSION,
                methods: methods.clone(),
                notifications: DEBUG_NOTIFICATIONS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                features: self.backend.features(),
            }],
            capabilities: methods,
            limits: Limits::default(),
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

    /// Release the target before the session ends. A failed detach is reported
    /// and keeps the session, so the caller knows the target is still held.
    fn handle_shutdown(&mut self) -> Result<Value, Error> {
        if self.state == SessionState::Detached {
            return Ok(json!({}));
        }
        self.handle_detach()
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
        parse_register_value(value)?;
        self.backend.write_register(context, name, value)?;
        Ok(json!({}))
    }

    fn handle_memory_read(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let addr = required_address(params, "address")?;
        let size = required_u64(params, "size")?;
        if size > DEBUG_MAX_READ as u64 {
            return Err(Error::new(
                codes::RESOURCE_EXHAUSTED,
                format!("requested {size} bytes exceeds max_read ({DEBUG_MAX_READ})"),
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
        self.require_stopped()?;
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
        if access.is_some() && kind != "watch" {
            return Err(Error::new(
                codes::INVALID_PARAMS,
                "`access` applies only to `watch` breakpoints",
            ));
        }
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
        self.require_stopped()?;
        let id = required_u64(params, "id")?;
        self.backend.remove_breakpoint(id)?;
        Ok(json!({}))
    }

    fn handle_step(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let context = required_u64(params, "context")?;
        let over = match params.get("over") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(over)) => *over,
            Some(_) => {
                return Err(Error::new(
                    codes::INVALID_PARAMS,
                    "`over` must be a boolean",
                ));
            }
        };
        let stop = self.backend.step(context, over).inspect_err(|error| {
            if error.code == codes::TIMEOUT {
                self.state = SessionState::Running;
            }
        })?;
        self.state = state_after(&stop);
        serde_json::to_value(stop).map_err(ser_err)
    }

    fn handle_continue(&mut self, params: &Value) -> Result<Value, Error> {
        self.require_stopped()?;
        let context = optional_u64(params, "context")?;
        self.backend.continue_exec(context)?;
        self.state = SessionState::Running;
        Ok(json!({}))
    }

    fn handle_interrupt(&mut self) -> Result<Value, Error> {
        self.require_attached()?;
        if !self.is_running() {
            return Err(Error::new(codes::BAD_STATE, "the target is not running"));
        }
        self.backend.interrupt()?;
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
            close_after_response: close,
        }
    }
}

/// Serve one session: answer `lines` in order, and announce the stops of a
/// running target in between. Returns when the session or `lines` ends.
pub fn serve<B: DebugTargetBackend>(
    provider: &mut DebugProvider<B>,
    lines: &Receiver<String>,
    out: &mut impl Write,
) -> io::Result<()> {
    loop {
        let result = provider.poll(POLL_INTERVAL);
        if !send(&result, out)? {
            return Ok(());
        }
        let line = if provider.is_running() {
            match lines.try_recv() {
                Ok(line) => line,
                Err(TryRecvError::Empty) => continue,
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        } else {
            match lines.recv() {
                Ok(line) => line,
                Err(_) => return Ok(()),
            }
        };
        if !send(&provider.handle_frame(&line), out)? {
            return Ok(());
        }
    }
}

/// Write the frames, and say whether the session goes on.
fn send(result: &FrameResult, out: &mut impl Write) -> io::Result<bool> {
    for frame in &result.frames {
        out.write_all(frame)?;
        out.flush()?;
    }
    Ok(!result.close)
}

fn state_after(stop: &StopInfo) -> SessionState {
    match stop.reason.as_str() {
        "exited" | "detached" => SessionState::Detached,
        _ => SessionState::Stopped,
    }
}

fn encode_frame(message: &impl Serialize) -> Vec<u8> {
    let mut frame = serde_json::to_vec(message).expect("wire messages serialize to JSON");
    frame.push(b'\n');
    frame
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

/// A register value: a hex string in the canonical form of an address, as wide
/// as the widest register a backend carries.
pub(crate) fn parse_register_value(value: &str) -> Result<u128, Error> {
    value
        .strip_prefix("0x")
        .and_then(|digits| u128::from_str_radix(digits, 16).ok())
        .filter(|number| format!("0x{number:x}") == value)
        .ok_or_else(|| {
            Error::new(
                codes::INVALID_PARAMS,
                "`value` must be canonical lowercase hex of at most 128 bits",
            )
        })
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
