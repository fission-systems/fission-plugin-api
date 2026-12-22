//! Windows `DbgEng` backend implementing RFC 0001 §7.1 `debug/1`.
//!
//! Wraps the official Windows debugging engine interfaces:
//! - `IDebugClient`: `AttachKernel` (`kdnet`), `AttachProcess` (`pid`), `OpenDumpFile` (`dump`)
//! - `IDebugControl`: `GetActualProcessorType`, `WaitForEvent`, `AddBreakpoint`/`RemoveBreakpoint`,
//!   `SetExecutionStatus`, `SetInterrupt`
//! - `IDebugDataSpaces`: `ReadVirtual`/`WriteVirtual`, `ReadPhysical`/`WritePhysical`
//! - `IDebugRegisters`: `GetIndexByName`, `GetValue`, `SetValue`
//! - `IDebugSymbols`: `GetNumberModules`, `GetModuleByIndex`, `GetModuleParameters`, `GetModuleNameString`
//! - `IDebugSystemObjects`: `GetNumberThreads`, `GetThreadIdsByIndex`, `SetCurrentThreadId`

use crate::{
    AttachInfo, BreakpointInfo, BreakpointRequest, DebugContext, DebugTargetBackend, MemorySpace,
    ModuleEntry, RegisterValue, StopInfo, PROVIDER_NAME,
};
use fission_plugin_protocol::{address, codes, parse_address, Error};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::mem::ManuallyDrop;
use std::os::raw::c_void;
use windows::core::{Interface, PCSTR};
use windows::Win32::Foundation::S_FALSE;
use windows::Win32::System::Diagnostics::Debug::Extensions::{
    DebugCreate, IDebugBreakpoint, IDebugClient, IDebugControl, IDebugDataSpaces, IDebugRegisters,
    IDebugSymbols2, IDebugSystemObjects, DEBUG_ATTACH_DEFAULT, DEBUG_ATTACH_KERNEL_CONNECTION,
    DEBUG_BREAKPOINT_CODE, DEBUG_BREAKPOINT_DATA, DEBUG_BREAKPOINT_ENABLED, DEBUG_BREAK_EXECUTE,
    DEBUG_BREAK_READ, DEBUG_BREAK_WRITE, DEBUG_END_ACTIVE_DETACH, DEBUG_ENGOPT_INITIAL_BREAK,
    DEBUG_INTERRUPT_ACTIVE, DEBUG_MODNAME_MODULE, DEBUG_MODULE_PARAMETERS, DEBUG_STATUS_GO,
    DEBUG_STATUS_STEP_INTO, DEBUG_STATUS_STEP_OVER, DEBUG_VALUE, DEBUG_VALUE_INT32,
    DEBUG_VALUE_INT64,
};

const WAIT_TIMEOUT_MS: u32 = 30_000;
const IMAGE_FILE_MACHINE_I386: u32 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u32 = 0xaa64;

struct DbgEngSession {
    client: IDebugClient,
    control: IDebugControl,
    data: IDebugDataSpaces,
    regs: IDebugRegisters,
    symbols: IDebugSymbols2,
    sysobj: IDebugSystemObjects,
    /// The engine owns breakpoint objects: they ignore reference counts and
    /// are deleted by `RemoveBreakpoint` or the end of the session. Dropping
    /// the wrapper after that would call `Release` on freed memory.
    breakpoints: BTreeMap<u64, (ManuallyDrop<IDebugBreakpoint>, BreakpointInfo)>,
    is_kernel: bool,
    ended: bool,
}

impl DbgEngSession {
    /// Let the target go, running and without a debugger, and end the session.
    fn end(&mut self) -> Result<(), Error> {
        if !self.ended {
            // DEBUG_END_PASSIVE also succeeds, but it kills a live process.
            // SAFETY: Takes a plain flag; the client interface is still held.
            unsafe { self.client.EndSession(DEBUG_END_ACTIVE_DETACH) }
                .map_err(|e| dbg_err("EndSession", e))?;
            self.ended = true;
        }
        Ok(())
    }
}

/// Covers every other way out: an attach that fails halfway, and a peer that
/// closes stdin while attached. Windows kills a process whose debugger exits.
impl Drop for DbgEngSession {
    fn drop(&mut self) {
        if let Err(error) = self.end() {
            eprintln!("{PROVIDER_NAME}: {}", error.message);
        }
    }
}

/// Live `DbgEng.dll` session backend (Windows only).
#[derive(Default)]
pub struct DbgEngBackend {
    session: Option<DbgEngSession>,
}

impl DbgEngBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn require(&self) -> Result<&DbgEngSession, Error> {
        self.session
            .as_ref()
            .ok_or_else(|| Error::new(codes::BAD_STATE, "DbgEng session is not attached"))
    }

    fn require_mut(&mut self) -> Result<&mut DbgEngSession, Error> {
        self.session
            .as_mut()
            .ok_or_else(|| Error::new(codes::BAD_STATE, "DbgEng session is not attached"))
    }

    fn create_session(is_kernel: bool) -> Result<DbgEngSession, Error> {
        // SAFETY: DebugCreate allocates a new DbgEng COM client interface and
        // transfers ownership to the returned smart pointer.
        let client: IDebugClient =
            unsafe { DebugCreate() }.map_err(|e| dbg_err("DebugCreate", e))?;
        let control = client
            .cast::<IDebugControl>()
            .map_err(|e| dbg_err("QueryInterface(IDebugControl)", e))?;
        let data = client
            .cast::<IDebugDataSpaces>()
            .map_err(|e| dbg_err("QueryInterface(IDebugDataSpaces)", e))?;
        let regs = client
            .cast::<IDebugRegisters>()
            .map_err(|e| dbg_err("QueryInterface(IDebugRegisters)", e))?;
        let symbols = client
            .cast::<IDebugSymbols2>()
            .map_err(|e| dbg_err("QueryInterface(IDebugSymbols2)", e))?;
        let sysobj = client
            .cast::<IDebugSystemObjects>()
            .map_err(|e| dbg_err("QueryInterface(IDebugSystemObjects)", e))?;

        Ok(DbgEngSession {
            client,
            control,
            data,
            regs,
            symbols,
            sysobj,
            breakpoints: BTreeMap::new(),
            is_kernel,
            ended: false,
        })
    }

    fn machine_identity(session: &DbgEngSession) -> (String, String) {
        // SAFETY: GetActualProcessorType writes a plain u32 out-param.
        let machine =
            unsafe { session.control.GetActualProcessorType() }.unwrap_or(IMAGE_FILE_MACHINE_AMD64);
        match machine {
            IMAGE_FILE_MACHINE_AMD64 => ("x86_64".into(), "x86:LE:64:default".into()),
            IMAGE_FILE_MACHINE_I386 => ("x86".into(), "x86:LE:32:default".into()),
            IMAGE_FILE_MACHINE_ARM64 => ("aarch64".into(), "AARCH64:LE:64:v8A".into()),
            other => (format!("unknown_0x{other:x}"), "unknown".into()),
        }
    }

    fn current_pc(session: &DbgEngSession) -> u64 {
        // SAFETY: GetInstructionOffset reads the current thread/CPU IP into a u64.
        unsafe { session.regs.GetInstructionOffset() }.unwrap_or(0)
    }

    fn current_context(session: &DbgEngSession) -> u64 {
        // SAFETY: GetCurrentThreadId returns the logical DbgEng thread/CPU index.
        u64::from(unsafe { session.sysobj.GetCurrentThreadId() }.unwrap_or(0))
    }

    fn wait_stop(session: &DbgEngSession, reason: &str) -> Result<StopInfo, Error> {
        // A timeout is the success code S_FALSE, which the generated wrapper
        // turns into `Ok`, so read the HRESULT itself. GetExecutionStatus does
        // not help: it says BREAK after a timeout too.
        // SAFETY: Calls the method through the vtable of a live interface, with
        // the arguments the wrapper would pass.
        let result = unsafe {
            (Interface::vtable(&session.control).WaitForEvent)(
                Interface::as_raw(&session.control),
                0,
                WAIT_TIMEOUT_MS,
            )
        };
        if result == S_FALSE {
            return Err(Error::new(
                codes::TIMEOUT,
                format!("the target did not stop within {WAIT_TIMEOUT_MS} ms and is still running"),
            ));
        }
        result.ok().map_err(|e| dbg_err("WaitForEvent", e))?;
        Ok(StopInfo {
            reason: reason.into(),
            context: Self::current_context(session),
            pc: address(Self::current_pc(session)),
            breakpoint: None,
            signal: None,
            exception: None,
            exit_code: None,
        })
    }

    fn query_contexts(session: &DbgEngSession) -> Result<Vec<DebugContext>, Error> {
        // SAFETY: GetNumberThreads returns thread count (CPU count on kernel targets).
        let total = unsafe { session.sysobj.GetNumberThreads() }
            .map_err(|e| dbg_err("GetNumberThreads", e))?;
        if total == 0 {
            return Ok(Vec::new());
        }
        let mut ids = vec![0u32; total as usize];
        // SAFETY: `ids` has capacity for `total` u32 entries.
        unsafe {
            session
                .sysobj
                .GetThreadIdsByIndex(0, total, Some(ids.as_mut_ptr()), None)
        }
        .map_err(|e| dbg_err("GetThreadIdsByIndex", e))?;
        let kind = if session.is_kernel { "cpu" } else { "thread" };
        Ok(ids
            .into_iter()
            .map(|id| DebugContext {
                id: u64::from(id),
                kind: kind.into(),
                name: None,
            })
            .collect())
    }
}

impl DebugTargetBackend for DbgEngBackend {
    fn attach(&mut self, target: &Value) -> Result<AttachInfo, Error> {
        let kind = target
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(codes::INVALID_PARAMS, "missing `target.kind`"))?;

        let session = match kind {
            "kdnet" => {
                let conn = target
                    .get("connection")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::new(
                            codes::INVALID_PARAMS,
                            "kdnet target requires `target.connection` (e.g. `net:port=50000,key=...`)",
                        )
                    })?;
                let c_conn = cstr(conn)?;
                let session = Self::create_session(true)?;
                // SAFETY: `c_conn` is a valid NUL-terminated string for the duration of the call.
                unsafe {
                    session.client.AttachKernel(
                        DEBUG_ATTACH_KERNEL_CONNECTION,
                        PCSTR(c_conn.as_ptr().cast()),
                    )
                }
                .map_err(|e| dbg_err("AttachKernel", e))?;
                session
            }
            "pid" => {
                let pid = target.get("pid").and_then(Value::as_u64).ok_or_else(|| {
                    Error::new(codes::INVALID_PARAMS, "pid target requires `target.pid`")
                })?;
                let session = Self::create_session(false)?;
                // Without this option the engine attaches but never stops the
                // process, so there is no stop to report.
                // SAFETY: Sets a session flag; no pointers are involved.
                unsafe { session.control.AddEngineOptions(DEBUG_ENGOPT_INITIAL_BREAK) }
                    .map_err(|e| dbg_err("AddEngineOptions", e))?;
                // SAFETY: Attaches to the requested live Windows process ID.
                unsafe {
                    session
                        .client
                        .AttachProcess(0, pid as u32, DEBUG_ATTACH_DEFAULT)
                }
                .map_err(|e| dbg_err("AttachProcess", e))?;
                session
            }
            "dump" => {
                let path = target.get("path").and_then(Value::as_str).ok_or_else(|| {
                    Error::new(codes::INVALID_PARAMS, "dump target requires `target.path`")
                })?;
                let c_path = cstr(path)?;
                let session = Self::create_session(false)?;
                // SAFETY: `c_path` is a valid NUL-terminated dump file path.
                unsafe { session.client.OpenDumpFile(PCSTR(c_path.as_ptr().cast())) }
                    .map_err(|e| dbg_err("OpenDumpFile", e))?;
                session
            }
            other => {
                return Err(Error::new(
                    codes::UNSUPPORTED,
                    format!(
                        "unsupported WinDbg target kind `{other}` (expected kdnet, pid, or dump)"
                    ),
                ));
            }
        };

        let stop = Self::wait_stop(&session, "interrupt")?;
        let (arch, language_id) = Self::machine_identity(&session);
        let contexts = Self::query_contexts(&session)?;
        self.session = Some(session);

        Ok(AttachInfo {
            arch,
            language_id,
            contexts,
            stop,
        })
    }

    fn detach(&mut self) -> Result<(), Error> {
        if let Some(session) = &mut self.session {
            session.end()?;
        }
        self.session = None;
        Ok(())
    }

    fn list_contexts(&mut self) -> Result<Vec<DebugContext>, Error> {
        Self::query_contexts(self.require()?)
    }

    fn read_registers(
        &mut self,
        context: u64,
        names: Option<&[String]>,
    ) -> Result<Vec<RegisterValue>, Error> {
        let session = self.require()?;
        // SAFETY: Switches the DbgEng logical thread/CPU context.
        unsafe { session.sysobj.SetCurrentThreadId(context as u32) }
            .map_err(|e| dbg_err("SetCurrentThreadId", e))?;

        let selected: Vec<String> = match names {
            Some(list) => list.to_vec(),
            None => default_register_names(Self::machine_identity(session).0.as_str()),
        };

        let mut out = Vec::with_capacity(selected.len());
        for name in selected {
            let c_name = cstr(&name)?;
            // SAFETY: Resolves a register name to its DbgEng register index.
            let index = unsafe { session.regs.GetIndexByName(PCSTR(c_name.as_ptr().cast())) }
                .map_err(|e| dbg_err("GetIndexByName", e))?;
            let mut val = DEBUG_VALUE::default();
            // SAFETY: Reads the register value into a zero-initialized DEBUG_VALUE.
            unsafe { session.regs.GetValue(index, &mut val) }
                .map_err(|e| dbg_err("GetValue", e))?;
            let (bits, raw) = match val.Type {
                DEBUG_VALUE_INT32 => (32, u64::from(unsafe { val.Anonymous.I32 })),
                DEBUG_VALUE_INT64 => (64, unsafe { val.Anonymous.Anonymous.I64 }),
                _ => (64, unsafe { val.Anonymous.Anonymous.I64 }),
            };
            out.push(RegisterValue {
                name,
                bits,
                value: address(raw),
            });
        }
        Ok(out)
    }

    fn write_register(&mut self, context: u64, name: &str, value_hex: &str) -> Result<(), Error> {
        let session = self.require()?;
        let parsed = parse_address(value_hex)?;
        // SAFETY: Switches the DbgEng logical thread/CPU context.
        unsafe { session.sysobj.SetCurrentThreadId(context as u32) }
            .map_err(|e| dbg_err("SetCurrentThreadId", e))?;
        let c_name = cstr(name)?;
        // SAFETY: Resolves a register name to its DbgEng register index.
        let index = unsafe { session.regs.GetIndexByName(PCSTR(c_name.as_ptr().cast())) }
            .map_err(|e| dbg_err("GetIndexByName", e))?;
        let mut val = DEBUG_VALUE {
            Type: DEBUG_VALUE_INT64,
            ..Default::default()
        };
        val.Anonymous.Anonymous.I64 = parsed;
        // SAFETY: Writes a valid 64-bit integer register value.
        unsafe { session.regs.SetValue(index, &val) }.map_err(|e| dbg_err("SetValue", e))
    }

    fn read_memory(
        &mut self,
        offset: u64,
        size: usize,
        space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        let session = self.require()?;
        let mut buf = vec![0u8; size];
        let mut bytes_read = 0u32;
        // SAFETY: `buf` provides `size` writable bytes and `bytes_read` is a valid out-pointer.
        let res = unsafe {
            match space {
                MemorySpace::Virtual => session.data.ReadVirtual(
                    offset,
                    buf.as_mut_ptr().cast::<c_void>(),
                    size as u32,
                    Some(&mut bytes_read),
                ),
                MemorySpace::Physical => session.data.ReadPhysical(
                    offset,
                    buf.as_mut_ptr().cast::<c_void>(),
                    size as u32,
                    Some(&mut bytes_read),
                ),
            }
        };
        res.map_err(|e| Error::new(codes::UNMAPPED, format!("DbgEng memory read failed: {e}")))?;
        buf.truncate(bytes_read as usize);
        Ok(buf)
    }

    fn write_memory(
        &mut self,
        offset: u64,
        bytes: &[u8],
        space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<(), Error> {
        let session = self.require()?;
        let mut written = 0u32;
        // SAFETY: `bytes` provides `bytes.len()` readable bytes and `written` is a valid out-pointer.
        let res = unsafe {
            match space {
                MemorySpace::Virtual => session.data.WriteVirtual(
                    offset,
                    bytes.as_ptr().cast::<c_void>(),
                    bytes.len() as u32,
                    Some(&mut written),
                ),
                MemorySpace::Physical => session.data.WritePhysical(
                    offset,
                    bytes.as_ptr().cast::<c_void>(),
                    bytes.len() as u32,
                    Some(&mut written),
                ),
            }
        };
        res.map_err(|e| dbg_err("WriteMemory", e))?;
        if written as usize != bytes.len() {
            return Err(Error::new(
                codes::UNMAPPED,
                format!(
                    "short memory write: wrote {written} of {} bytes",
                    bytes.len()
                ),
            ));
        }
        Ok(())
    }

    fn set_breakpoint(&mut self, req: BreakpointRequest) -> Result<u64, Error> {
        let session = self.require_mut()?;
        let bp_type = if req.kind == "watch" {
            DEBUG_BREAKPOINT_DATA
        } else {
            DEBUG_BREAKPOINT_CODE
        };
        // SAFETY: Creates a breakpoint object owned by `session.control`.
        let bp = unsafe { session.control.AddBreakpoint(bp_type, u32::MAX) }
            .map(ManuallyDrop::new)
            .map_err(|e| dbg_err("AddBreakpoint", e))?;
        // SAFETY: Configures the newly created breakpoint address and flags.
        unsafe {
            bp.SetOffset(req.address)
                .map_err(|e| dbg_err("SetOffset", e))?;
            if req.kind == "watch" {
                let access = match req.access.as_deref() {
                    Some("r") => DEBUG_BREAK_READ,
                    Some("w") => DEBUG_BREAK_WRITE,
                    _ => DEBUG_BREAK_READ | DEBUG_BREAK_WRITE,
                };
                bp.SetDataParameters(req.size.unwrap_or(1), access)
                    .map_err(|e| dbg_err("SetDataParameters", e))?;
            } else if req.kind == "hardware" {
                bp.SetDataParameters(1, DEBUG_BREAK_EXECUTE)
                    .map_err(|e| dbg_err("SetDataParameters", e))?;
            }
            bp.AddFlags(DEBUG_BREAKPOINT_ENABLED)
                .map_err(|e| dbg_err("AddFlags", e))?;
        }
        // SAFETY: Retrieves DbgEng's assigned numeric breakpoint ID.
        let id = u64::from(unsafe { bp.GetId() }.map_err(|e| dbg_err("GetId", e))?);
        session.breakpoints.insert(
            id,
            (
                bp,
                BreakpointInfo {
                    id,
                    address: address(req.address),
                    kind: req.kind,
                    enabled: true,
                },
            ),
        );
        Ok(id)
    }

    fn remove_breakpoint(&mut self, id: u64) -> Result<(), Error> {
        let session = self.require_mut()?;
        let (bp, _) = session
            .breakpoints
            .remove(&id)
            .ok_or_else(|| Error::new(codes::NOT_FOUND, format!("unknown breakpoint id {id}")))?;
        // SAFETY: Removes a breakpoint previously created via AddBreakpoint.
        unsafe { session.control.RemoveBreakpoint(&*bp) }
            .map_err(|e| dbg_err("RemoveBreakpoint", e))
    }

    fn list_breakpoints(&mut self) -> Result<Vec<BreakpointInfo>, Error> {
        let session = self.require()?;
        Ok(session
            .breakpoints
            .values()
            .map(|(_, info)| info.clone())
            .collect())
    }

    fn step(&mut self, context: u64, over: bool) -> Result<StopInfo, Error> {
        let session = self.require()?;
        // SAFETY: Selects the context and requests a single step into/over.
        unsafe {
            session
                .sysobj
                .SetCurrentThreadId(context as u32)
                .map_err(|e| dbg_err("SetCurrentThreadId", e))?;
            session
                .control
                .SetExecutionStatus(if over {
                    DEBUG_STATUS_STEP_OVER
                } else {
                    DEBUG_STATUS_STEP_INTO
                })
                .map_err(|e| dbg_err("SetExecutionStatus", e))?;
        }
        Self::wait_stop(session, "step")
    }

    fn continue_exec(&mut self, _context: Option<u64>) -> Result<Option<StopInfo>, Error> {
        let session = self.require()?;
        // SAFETY: Resumes target execution.
        unsafe { session.control.SetExecutionStatus(DEBUG_STATUS_GO) }
            .map_err(|e| dbg_err("SetExecutionStatus(GO)", e))?;
        let stop = Self::wait_stop(session, "breakpoint")?;
        Ok(Some(stop))
    }

    fn interrupt(&mut self) -> Result<Option<StopInfo>, Error> {
        let session = self.require()?;
        // SAFETY: Requests an active break-in interrupt on the target.
        unsafe { session.control.SetInterrupt(DEBUG_INTERRUPT_ACTIVE) }
            .map_err(|e| dbg_err("SetInterrupt", e))?;
        Ok(Some(Self::wait_stop(session, "interrupt")?))
    }

    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, Error> {
        let session = self.require()?;
        let mut loaded = 0u32;
        let mut unloaded = 0u32;
        // SAFETY: Queries loaded module counts into valid out-pointers.
        unsafe { session.symbols.GetNumberModules(&mut loaded, &mut unloaded) }
            .map_err(|e| dbg_err("GetNumberModules", e))?;

        let mut out = Vec::with_capacity(loaded as usize);
        for index in 0..loaded {
            // SAFETY: Reads the image base of module `index`.
            let Ok(base) = (unsafe { session.symbols.GetModuleByIndex(index) }) else {
                continue;
            };
            let mut params = DEBUG_MODULE_PARAMETERS::default();
            // SAFETY: Writes parameters for module at `base`.
            if unsafe {
                session
                    .symbols
                    .GetModuleParameters(1, Some(&base), 0, &mut params)
            }
            .is_err()
            {
                continue;
            }
            let mut name_buf = vec![0u8; 256];
            let mut name_len = 0u32;
            // SAFETY: `name_buf` provides 256 writable bytes for the ANSI module name.
            let name = if unsafe {
                session.symbols.GetModuleNameString(
                    DEBUG_MODNAME_MODULE,
                    index,
                    base,
                    Some(&mut name_buf),
                    Some(&mut name_len),
                )
            }
            .is_ok()
            {
                let end = name_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_buf.len());
                String::from_utf8_lossy(&name_buf[..end]).into_owned()
            } else {
                format!("mod_0x{base:x}")
            };
            out.push(ModuleEntry {
                name,
                base: address(base),
                size: u64::from(params.Size),
                path: None,
            });
        }
        Ok(out)
    }
}

fn default_register_names(arch: &str) -> Vec<String> {
    match arch {
        "x86_64" => [
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip", "efl",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        "x86" => [
            "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "efl",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        "aarch64" => ["x0", "x1", "x2", "x3", "x29", "x30", "sp", "pc", "psr"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn cstr(s: &str) -> Result<CString, Error> {
    CString::new(s)
        .map_err(|_| Error::new(codes::INVALID_PARAMS, "string must not contain NUL bytes"))
}

fn dbg_err(op: &str, e: windows::core::Error) -> Error {
    Error::new(codes::TARGET, format!("DbgEng {op} failed: {e}"))
}
