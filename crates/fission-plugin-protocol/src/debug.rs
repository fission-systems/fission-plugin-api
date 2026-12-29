//! `debug/1`: the typed contract for live targets.
//!
//! `docs/namespaces/debug.md` is the contract. Params reject unknown fields,
//! as a callee must; results ignore them, as a caller must. Methods that take
//! or answer nothing share [`NoParams`] and [`NoResult`].
//!
//! # Example
//! ```
//! use fission_plugin_protocol::debug::{ContextId, Stop};
//!
//! let wire = r#"{"reason":"step","context":"cpu:0","pc":"0x401000"}"#;
//! let stop: Stop = serde_json::from_str(wire).unwrap();
//! assert_eq!(stop.context, Some(ContextId::Name("cpu:0".into())));
//! assert_eq!(serde_json::to_string(&stop).unwrap(), wire);
//! ```
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const NAMESPACE: &str = "debug";
pub const VERSION: u32 = 1;

/// The only notification of the namespace; its params are a [`Stop`].
pub const STOPPED: &str = "debug.stopped";

/// Every method of the namespace. A provider serves the ones it lists in
/// `hello`.
pub const METHODS: &[&str] = &[
    "debug.capabilities",
    "debug.attach",
    "debug.launch",
    "debug.detach",
    "debug.terminate",
    "debug.continue",
    "debug.interrupt",
    "debug.step",
    "debug.events.poll",
    "debug.contexts.list",
    "debug.registers.read",
    "debug.registers.write",
    "debug.memory.read",
    "debug.memory.write",
    "debug.memory.allocate",
    "debug.memory.free",
    "debug.memory.protection.get",
    "debug.memory.protection.set",
    "debug.breakpoint.set",
    "debug.breakpoint.remove",
    "debug.breakpoint.list",
    "debug.breakpoint.enable",
    "debug.signal.get",
    "debug.signal.discard",
    "debug.modules.list",
    "debug.modules.report",
    "debug.modules.exports",
    "debug.modules.imports",
    "debug.identity",
];

/// The params of a method that takes none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

/// The result of a method that only succeeds or fails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoResult {}

/// A thread or CPU. Opaque: a caller sends it back as it received it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContextId {
    Number(u64),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context {
    pub id: ContextId,
    /// `thread` or `cpu`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_main: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended: Option<bool>,
}

/// Why and where the target stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stop {
    /// `breakpoint`, `watchpoint`, `step`, `interrupt`, `signal`,
    /// `exception`, `exited` or `detached`.
    pub reason: String,
    /// Absent only with `exited` or `detached`, like `pc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breakpoint: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_chance: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
}

/// What a `debug.events.poll` can deliver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Stop {
        stop: Stop,
    },
    ProcessCreated {
        pid: u32,
        context: ContextId,
    },
    ThreadCreated {
        context: ContextId,
    },
    ThreadExited {
        context: ContextId,
    },
    ModuleLoaded {
        base: String,
        name: String,
        /// The context that raised the event, when the debugger says.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<ContextId>,
    },
    ModuleUnloaded {
        base: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<ContextId>,
    },
    /// Text the target sent to the debugger.
    Output {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<ContextId>,
    },
    /// A type this version does not know. A caller ignores it.
    #[serde(other)]
    Unknown,
}

/// The host's capability report, passed through.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapabilitiesResult {
    pub schema_version: u16,
    pub backend: String,
    pub availability: Value,
    pub operations: Value,
    /// The fields of the report that the contract does not fix.
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

/// What `debug.attach` attaches to. Its other fields are the provider's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Target {
    pub kind: String,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachParams {
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachResult {
    pub arch: String,
    pub language_id: String,
    pub contexts: Vec<Context>,
    /// Absent when the attach leaves the target running, which only a
    /// provider with `features.pull_events` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<Stop>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchParams {
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchResult {
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContinueParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepParams {
    pub context: ContextId,
    /// Only with `features.step_over`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over: Option<bool>,
    /// Only with `features.step_out`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StepResult {
    /// The step outlives the call (`features.async_step`); its stop arrives
    /// as after `debug.continue`.
    Running {
        running: bool,
    },
    Stopped(Stop),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsPollParams {
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsPollResult {
    /// `None` when nothing arrived in time.
    pub event: Option<Event>,
}

pub type ContextsListResult = Vec<Context>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistersReadParams {
    pub context: ContextId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// The SLEIGH register name for the target's `language_id`.
    pub name: String,
    pub bits: u32,
    pub value: String,
}

pub type RegistersReadResult = Vec<Register>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistersWriteParams {
    pub context: ContextId,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySpace {
    Virtual,
    Physical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReadParams {
    pub address: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<MemorySpace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextId>,
    /// Only with `features.partial_reads`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryReadResult {
    pub address: String,
    pub bytes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryWriteParams {
    pub address: String,
    pub bytes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<MemorySpace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryAllocateParams {
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAllocateResult {
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryFreeParams {
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryProtectionGetParams {
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryProtectionGetResult {
    /// The target OS's page-protection constant.
    pub protection: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryProtectionSetParams {
    pub address: String,
    pub size: u64,
    pub protection: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointKind {
    Software,
    Hardware,
    Watch,
}

/// What a `watch` breakpoint stops on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchAccess {
    R,
    W,
    Rw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakpointSetParams {
    pub address: String,
    pub kind: BreakpointKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<WatchAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<MemorySpace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointSetResult {
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakpointRemoveParams {
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breakpoint {
    pub id: u64,
    pub address: String,
    /// A string, not [`BreakpointKind`]: a newer provider may add a kind.
    pub kind: String,
    pub enabled: bool,
    /// How many times the target stopped here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hits: Option<u64>,
    /// The provider removes it by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporary: Option<bool>,
}

pub type BreakpointListResult = Vec<Breakpoint>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakpointEnableParams {
    pub id: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakpointEnableResult {
    /// False when the breakpoint was already in that state.
    pub changed: bool,
}

/// The result of `debug.signal.get` and of `debug.signal.discard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalResult {
    pub signal: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    pub base: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

pub type ModulesListResult = Vec<Module>;

/// Fission's module report. Unknown values are `null` on the wire, not absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleReport {
    pub schema_version: u16,
    pub pid: u32,
    /// `complete` or `partial`.
    pub completeness: String,
    pub modules: Vec<ReportedModule>,
    /// Mappings without a backing file, such as stacks and heaps.
    pub other_mappings: Vec<Mapping>,
    /// Why the report is partial or lacks address transforms.
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedModule {
    pub path: String,
    pub name: String,
    pub device: Option<String>,
    pub inode: Option<u64>,
    pub mappings: Vec<Mapping>,
    pub address_transform: AddressTransform,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mapping {
    /// Inclusive.
    pub runtime_start: String,
    /// Exclusive.
    pub runtime_end: String,
    pub file_offset: Option<String>,
    pub permissions: Option<String>,
    pub path: Option<String>,
}

/// How an analysis address relates to a runtime address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AddressTransform {
    Resolved {
        format: String,
        analysis_address_domain: String,
        runtime_address_domain: String,
        formula: String,
        load_bias: i64,
    },
    NotApplicable {
        reason: String,
    },
    Unavailable {
        reason: String,
    },
}

/// The params of `debug.modules.exports` and of `debug.modules.imports`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleSymbolsParams {
    pub base: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub name: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
}

pub type ModulesExportsResult = Vec<Export>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// The library the import binds to.
    pub module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    pub address: String,
}

pub type ModulesImportsResult = Vec<Import>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityParams {
    pub session_id: String,
}

/// Binds a capture to one process lifetime. Unknown values are `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub host_id: Option<String>,
    pub session_id: String,
    pub pid: u32,
    pub lifetime_token: Option<String>,
    pub architecture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResult {
    /// `None` when the provider cannot bind one.
    pub identity: Option<Identity>,
}
