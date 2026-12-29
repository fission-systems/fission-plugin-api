//! Windows `DbgEng` backend implementing RFC 0001 §7.1 `debug/1`.
//!
//! Wraps the official Windows debugging engine interfaces:
//! - `IDebugClient`: `AttachKernel` (`kdnet`), `AttachProcess` (`pid`), `OpenDumpFile` (`dump`)
//! - `IDebugControl`: `GetActualProcessorType`, `WaitForEvent`, `AddBreakpoint`/`RemoveBreakpoint`,
//!   `SetExecutionStatus`, `SetInterrupt`, `GetLastEventInformation`
//! - `IDebugDataSpaces`: `ReadVirtual`/`WriteVirtual`, `ReadPhysical`/`WritePhysical`
//! - `IDebugRegisters`: `GetIndexByName`, `GetDescription`, `GetValue`, `SetValue`
//! - `IDebugSymbols`: `GetNumberModules`, `GetModuleByIndex`, `GetModuleParameters`, `GetModuleNameString`
//! - `IDebugSystemObjects`: `GetNumberThreads`, `GetThreadIdsByIndex`, `SetCurrentThreadId`,
//!   `GetCurrentProcessHandle` (to try a breakpoint address with `WriteProcessMemory`)
//!
//! The engine runs a target only inside `WaitForEvent`, and only on the thread
//! that attached to it, so it gets a thread of its own ([`Engine`]) that waits
//! until the target stops. [`DbgEngBackend`] is the handle to that thread.
//!
//! Waiting in short slices on one thread does not work. After a timeout the
//! engine takes the target for stopped although it runs: `SetInterrupt` no
//! longer breaks in, and the next wait crashes if a breakpoint is set.

use crate::{
    parse_register_value, AttachInfo, BreakpointInfo, BreakpointRequest, DebugContext,
    DebugTargetBackend, MemorySpace, ModuleEntry, RegisterValue, StopInfo, PROVIDER_NAME,
};
use fission_plugin_protocol::{address, codes, Error};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::mem::ManuallyDrop;
use std::os::raw::c_void;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;
use windows::core::{Interface, PCSTR};
use windows::Win32::Foundation::{
    HANDLE, STATUS_BREAKPOINT, STATUS_SINGLE_STEP, STATUS_WX86_BREAKPOINT, STATUS_WX86_SINGLE_STEP,
    S_FALSE,
};
use windows::Win32::System::Diagnostics::Debug::Extensions::{
    DebugCreate, IDebugBreakpoint, IDebugClient, IDebugControl, IDebugDataSpaces, IDebugRegisters,
    IDebugSymbols2, IDebugSystemObjects, DEBUG_ATTACH_DEFAULT, DEBUG_ATTACH_KERNEL_CONNECTION,
    DEBUG_BREAKPOINT_CODE, DEBUG_BREAKPOINT_DATA, DEBUG_BREAKPOINT_ENABLED, DEBUG_BREAK_EXECUTE,
    DEBUG_BREAK_READ, DEBUG_BREAK_WRITE, DEBUG_END_ACTIVE_DETACH, DEBUG_ENGOPT_FINAL_BREAK,
    DEBUG_ENGOPT_INITIAL_BREAK, DEBUG_EVENT_BREAKPOINT, DEBUG_EVENT_EXCEPTION,
    DEBUG_EVENT_EXIT_PROCESS, DEBUG_INTERRUPT_ACTIVE, DEBUG_LAST_EVENT_INFO_BREAKPOINT,
    DEBUG_LAST_EVENT_INFO_EXCEPTION, DEBUG_LAST_EVENT_INFO_EXIT_PROCESS, DEBUG_MODNAME_MODULE,
    DEBUG_MODULE_PARAMETERS, DEBUG_REGISTER_DESCRIPTION, DEBUG_REGISTER_SUB_REGISTER,
    DEBUG_STATUS_GO, DEBUG_STATUS_STEP_INTO, DEBUG_STATUS_STEP_OVER, DEBUG_VALUE,
    DEBUG_VALUE_FLOAT128, DEBUG_VALUE_FLOAT32, DEBUG_VALUE_FLOAT64, DEBUG_VALUE_FLOAT80,
    DEBUG_VALUE_INT16, DEBUG_VALUE_INT32, DEBUG_VALUE_INT64, DEBUG_VALUE_INT8,
    DEBUG_VALUE_VECTOR128, DEBUG_VALUE_VECTOR64,
};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};

/// How long `debug.attach` and `debug.step` wait for their stop.
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// `INFINITE` from `winbase.h`.
const INFINITE: u32 = u32::MAX;
/// DR0 to DR3, shared by `hardware` and `watch` breakpoints.
const DEBUG_REGISTERS: usize = 4;
const IMAGE_FILE_MACHINE_I386: u32 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u32 = 0xaa64;

/// What `GetLastEventInformation` writes; the event type says which.
#[repr(C)]
union EventDetail {
    breakpoint: DEBUG_LAST_EVENT_INFO_BREAKPOINT,
    exception: DEBUG_LAST_EVENT_INFO_EXCEPTION,
    exit: DEBUG_LAST_EVENT_INFO_EXIT_PROCESS,
}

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
    /// Attached to a running process, not a kernel or a dump.
    live_process: bool,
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

/// Covers an attach that fails halfway.
impl Drop for DbgEngSession {
    fn drop(&mut self) {
        if let Err(error) = self.end() {
            eprintln!("{PROVIDER_NAME}: {}", error.message);
        }
    }
}

/// One register, as `GetDescription` describes it.
struct Register {
    index: u32,
    /// `DEBUG_VALUE_*`, the type the engine reads and writes it in.
    value_type: u32,
    bits: u32,
}

/// The engine and its session. It never leaves the thread it was made on.
#[derive(Default)]
struct Engine {
    session: Option<DbgEngSession>,
}

type Call = Box<dyn FnOnce(&mut Engine) + Send>;

/// The control interface of the current session, for `SetInterrupt` only.
struct Interrupter(*mut c_void);

// SAFETY: SetInterrupt is the one method used through this pointer, and it
// "can be called at any time and from any thread".
unsafe impl Send for Interrupter {}

/// Live `DbgEng.dll` session backend (Windows only).
///
/// While the target runs the engine thread is busy waiting for it, so only
/// `poll_stop`, `interrupt` and `detach` may be called then.
pub struct DbgEngBackend {
    calls: Sender<Call>,
    /// Set from a successful attach until the session is released.
    interrupter: Option<Interrupter>,
    /// Receives the stop of the target while it runs.
    running: Option<Receiver<Result<StopInfo, Error>>>,
    /// `interrupt` was called since the target last stopped.
    interrupted: bool,
    /// A requested break-in has not been seen. It outlives `interrupted` when
    /// the target stops for another reason first.
    break_in_pending: bool,
}

impl Default for DbgEngBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DbgEngBackend {
    pub fn new() -> Self {
        let (calls, queue) = channel::<Call>();
        std::thread::spawn(move || {
            let mut engine = Engine::default();
            for call in queue {
                call(&mut engine);
            }
        });
        Self {
            calls,
            interrupter: None,
            running: None,
            interrupted: false,
            break_in_pending: false,
        }
    }

    /// Queue a call for the engine thread. Its result arrives later.
    fn submit<T: Send + 'static>(
        &self,
        call: impl FnOnce(&mut Engine) -> Result<T, Error> + Send + 'static,
    ) -> Receiver<Result<T, Error>> {
        let (sender, result) = channel();
        // Both sends fail only if the other side is gone, which the receiver
        // of the result finds out.
        let _ = self.calls.send(Box::new(move |engine| {
            let _ = sender.send(call(engine));
        }));
        result
    }

    /// Make a call on the engine thread and wait for its result.
    fn call<T: Send + 'static>(
        &self,
        call: impl FnOnce(&mut Engine) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        if self.running.is_some() {
            return Err(Error::new(codes::BAD_STATE, "the target is running"));
        }
        self.submit(call)
            .recv()
            .unwrap_or_else(|_| Err(engine_gone()))
    }

    /// Let the target run with `status`, and wait for its stop in the
    /// background.
    fn run(&mut self, context: Option<u64>, status: u32) -> Result<(), Error> {
        self.call(move |engine| engine.set_running(context, status))?;
        let stepping = context.is_some();
        self.interrupted = false;
        self.running = Some(self.submit(move |engine| engine.wait_for_stop(stepping)));
        Ok(())
    }

    /// Release the target, which must not be running.
    fn release(&mut self) -> Result<(), Error> {
        self.call(Engine::detach)?;
        self.interrupter = None;
        self.break_in_pending = false;
        Ok(())
    }
}

/// Covers every way out without a `debug.detach`, such as a peer that closes
/// stdin while the target runs. Windows kills a process whose debugger exits.
impl Drop for DbgEngBackend {
    fn drop(&mut self) {
        if let Err(error) = self.detach() {
            eprintln!("{PROVIDER_NAME}: {}", error.message);
        }
    }
}

impl DebugTargetBackend for DbgEngBackend {
    fn attach(&mut self, target: &Value) -> Result<AttachInfo, Error> {
        let target = target.clone();
        let (info, interrupter) = self.call(move |engine| engine.attach(&target))?;
        self.interrupter = Some(interrupter);
        Ok(info)
    }

    fn detach(&mut self) -> Result<(), Error> {
        if self.running.is_some() {
            // The engine thread can do nothing else until the target stops.
            self.interrupt()?;
            if self.poll_stop(WAIT_TIMEOUT)?.is_none() {
                return Err(still_running());
            }
        }
        self.release()
    }

    fn list_contexts(&mut self) -> Result<Vec<DebugContext>, Error> {
        self.call(|engine| Engine::query_contexts(engine.require()?))
    }

    fn read_registers(
        &mut self,
        context: u64,
        names: Option<&[String]>,
    ) -> Result<Vec<RegisterValue>, Error> {
        let names = names.map(<[String]>::to_vec);
        self.call(move |engine| engine.read_registers(context, names.as_deref()))
    }

    fn write_register(&mut self, context: u64, name: &str, value_hex: &str) -> Result<(), Error> {
        let (name, value_hex) = (name.to_string(), value_hex.to_string());
        self.call(move |engine| engine.write_register(context, &name, &value_hex))
    }

    fn read_memory(
        &mut self,
        address: u64,
        size: usize,
        space: MemorySpace,
        context: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        self.call(move |engine| engine.read_memory(address, size, space, context))
    }

    fn write_memory(
        &mut self,
        address: u64,
        bytes: &[u8],
        space: MemorySpace,
        context: Option<u64>,
    ) -> Result<(), Error> {
        let bytes = bytes.to_vec();
        self.call(move |engine| engine.write_memory(address, &bytes, space, context))
    }

    fn set_breakpoint(&mut self, req: BreakpointRequest) -> Result<u64, Error> {
        self.call(move |engine| engine.set_breakpoint(req))
    }

    fn remove_breakpoint(&mut self, id: u64) -> Result<(), Error> {
        self.call(move |engine| engine.remove_breakpoint(id))
    }

    fn list_breakpoints(&mut self) -> Result<Vec<BreakpointInfo>, Error> {
        self.call(|engine| engine.list_breakpoints())
    }

    fn step(&mut self, context: u64, over: bool) -> Result<StopInfo, Error> {
        let status = if over {
            DEBUG_STATUS_STEP_OVER
        } else {
            DEBUG_STATUS_STEP_INTO
        };
        self.run(Some(context), status)?;
        self.poll_stop(WAIT_TIMEOUT)?.ok_or_else(still_running)
    }

    fn continue_exec(&mut self, context: Option<u64>) -> Result<(), Error> {
        if context.is_some() {
            return Err(Error::new(
                codes::UNSUPPORTED,
                "DbgEng resumes every context; send `debug.continue` without `context`",
            ));
        }
        self.run(None, DEBUG_STATUS_GO)
    }

    fn poll_stop(&mut self, timeout: Duration) -> Result<Option<StopInfo>, Error> {
        let Some(stop) = &self.running else {
            return Err(Error::new(codes::BAD_STATE, "the target is not running"));
        };
        let stop = match stop.recv_timeout(timeout) {
            Err(RecvTimeoutError::Timeout) => return Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(engine_gone()),
            Ok(stop) => stop,
        };
        self.running = None;
        let mut stop = stop?;
        // A break-in is a breakpoint exception on a thread made for it.
        let break_in = [STATUS_BREAKPOINT, STATUS_WX86_BREAKPOINT]
            .iter()
            .any(|code| stop.exception == Some(code.0 as u32));
        if break_in && std::mem::take(&mut self.break_in_pending) {
            stop.reason = "interrupt".into();
            stop.exception = None;
        }
        if stop.reason == "exited" {
            self.release()?;
        }
        Ok(Some(stop))
    }

    fn interrupt(&mut self) -> Result<(), Error> {
        let Some(Interrupter(control)) = &self.interrupter else {
            return Err(Error::new(
                codes::BAD_STATE,
                "DbgEng session is not attached",
            ));
        };
        // Every request starts a break-in, and one stop answers only one.
        if !self.interrupted {
            // SAFETY: The session holds this interface until `release`, which
            // also clears the pointer. SetInterrupt may be called from here.
            let control = unsafe { IDebugControl::from_raw_borrowed(control) }
                .expect("the control interface is not null");
            // SAFETY: Takes a plain flag.
            unsafe { control.SetInterrupt(DEBUG_INTERRUPT_ACTIVE) }
                .map_err(|e| dbg_err("SetInterrupt", e))?;
            self.interrupted = true;
            self.break_in_pending = true;
        }
        Ok(())
    }

    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, Error> {
        self.call(|engine| engine.list_modules())
    }
}

fn still_running() -> Error {
    Error::new(
        codes::TIMEOUT,
        format!("the target did not stop within {WAIT_TIMEOUT:?} and is still running"),
    )
}

fn engine_gone() -> Error {
    Error::new(codes::TARGET, "the DbgEng thread is gone")
}

impl Engine {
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
            live_process: false,
            ended: false,
        })
    }

    fn machine_identity(session: &DbgEngSession) -> Result<(String, String), Error> {
        // SAFETY: GetActualProcessorType writes a plain u32 out-param.
        identify(unsafe { session.control.GetActualProcessorType() })
    }

    /// Make `context` the current thread or CPU. DbgEng takes 32 bits, so an id
    /// it does not have must not be cut down to one that it does.
    fn select_context(session: &DbgEngSession, context: u64) -> Result<(), Error> {
        let contexts = Self::query_contexts(session)?;
        if !contexts.iter().any(|known| known.id == context) {
            return Err(Error::new(
                codes::NOT_FOUND,
                format!("unknown context {context}"),
            ));
        }
        // SAFETY: Switches the DbgEng logical thread/CPU context.
        unsafe { session.sysobj.SetCurrentThreadId(context as u32) }
            .map_err(|e| dbg_err("SetCurrentThreadId", e))
    }

    /// The engine takes a `software` breakpoint at any address, and writes its
    /// instruction with `WriteProcessMemory` when the process resumes. Where
    /// that fails, so does the wait, and the session is over. So try it now,
    /// with the byte that is there.
    ///
    /// `WriteVirtual` is no such test: it also writes to read-only pages of an
    /// image, such as `.rdata`, where the breakpoint fails. Memory that is freed
    /// or protected after the breakpoint went in needs no other test: the engine
    /// goes on.
    fn check_patchable(session: &DbgEngSession, address: u64) -> Result<(), Error> {
        let unmapped = |reason: &dyn std::fmt::Display| {
            Error::new(
                codes::UNMAPPED,
                format!("no memory for a breakpoint at {address:#x}: {reason}"),
            )
        };
        // SAFETY: DbgEng keeps this handle while the process is attached.
        let process = unsafe { session.sysobj.GetCurrentProcessHandle() }
            .map_err(|e| dbg_err("GetCurrentProcessHandle", e))?;
        let process = HANDLE(process as usize as *mut c_void);
        let at = usize::try_from(address).map_err(|e| unmapped(&e))? as *const c_void;
        let mut byte = 0u8;
        // SAFETY: Reads one byte of the process into `byte`.
        unsafe { ReadProcessMemory(process, at, (&raw mut byte).cast(), 1, None) }
            .map_err(|e| unmapped(&e))?;
        // SAFETY: Writes back the byte just read; the process is stopped, so
        // nothing has changed it in between.
        unsafe { WriteProcessMemory(process, at, (&raw const byte).cast(), 1, None) }.map_err(|e| {
            Error::new(
                codes::UNSUPPORTED,
                format!(
                    "cannot write a breakpoint instruction at {address:#x} \
                     (a `hardware` breakpoint writes none): {e}"
                ),
            )
        })
    }

    /// Let the target run, and return when it stops or `timeout_ms` passes.
    /// After a timeout the session is good for nothing but its end.
    fn wait(session: &DbgEngSession, timeout_ms: u32) -> Result<(), Error> {
        // A timeout is the success code S_FALSE, which the generated wrapper
        // turns into `Ok`, so read the HRESULT itself. GetExecutionStatus does
        // not help: it says BREAK after a timeout too.
        // SAFETY: Calls the method through the vtable of a live interface, with
        // the arguments the wrapper would pass.
        let result = unsafe {
            (Interface::vtable(&session.control).WaitForEvent)(
                Interface::as_raw(&session.control),
                0,
                timeout_ms,
            )
        };
        if result == S_FALSE {
            return Err(still_running());
        }
        result.ok().map_err(|e| dbg_err("WaitForEvent", e))
    }

    /// Choose how the target runs in the next wait, and `context` for a step.
    fn set_running(&mut self, context: Option<u64>, status: u32) -> Result<(), Error> {
        let session = self.require()?;
        if let Some(context) = context {
            Self::select_context(session, context)?;
        }
        // SAFETY: Takes a plain status code.
        unsafe { session.control.SetExecutionStatus(status) }
            .map_err(|e| dbg_err("SetExecutionStatus", e))
    }

    fn wait_for_stop(&mut self, stepping: bool) -> Result<StopInfo, Error> {
        let session = self.require()?;
        Self::wait(session, INFINITE)?;
        Self::describe_stop(session, stepping)
    }

    /// A stop of the current thread or CPU, which is the one the event is from.
    fn stop_here(session: &DbgEngSession, reason: &str) -> Result<StopInfo, Error> {
        // SAFETY: GetCurrentThreadId returns the logical DbgEng thread/CPU index.
        let context = unsafe { session.sysobj.GetCurrentThreadId() }
            .map_err(|e| dbg_err("GetCurrentThreadId", e))?;
        // SAFETY: GetInstructionOffset reads the current thread/CPU IP into a u64.
        let pc = unsafe { session.regs.GetInstructionOffset() }
            .map_err(|e| dbg_err("GetInstructionOffset", e))?;
        Ok(StopInfo {
            reason: reason.into(),
            context: u64::from(context),
            pc: address(pc),
            breakpoint: None,
            signal: None,
            exception: None,
            exit_code: None,
        })
    }

    fn describe_stop(session: &DbgEngSession, stepping: bool) -> Result<StopInfo, Error> {
        let (mut event, mut process, mut thread) = (0, 0, 0);
        let mut detail = EventDetail {
            exception: DEBUG_LAST_EVENT_INFO_EXCEPTION::default(),
        };
        // SAFETY: Every pointer is valid for writes, and `detail` is passed
        // with its own size.
        unsafe {
            session.control.GetLastEventInformation(
                &mut event,
                &mut process,
                &mut thread,
                Some((&raw mut detail).cast()),
                std::mem::size_of::<EventDetail>() as u32,
                None,
                None,
                None,
            )
        }
        .map_err(|e| dbg_err("GetLastEventInformation", e))?;

        match event {
            DEBUG_EVENT_BREAKPOINT => {
                // SAFETY: The engine filled in this field for this event, and
                // every bit pattern is a valid u32.
                let id = u64::from(unsafe { detail.breakpoint.Id });
                let watch =
                    matches!(session.breakpoints.get(&id), Some((_, b)) if b.kind == "watch");
                Ok(StopInfo {
                    breakpoint: Some(id),
                    ..Self::stop_here(session, if watch { "watchpoint" } else { "breakpoint" })?
                })
            }
            DEBUG_EVENT_EXCEPTION => {
                // SAFETY: As above.
                let code = unsafe { detail.exception.ExceptionRecord.ExceptionCode };
                if stepping && matches!(code, STATUS_SINGLE_STEP | STATUS_WX86_SINGLE_STEP) {
                    return Self::stop_here(session, "step");
                }
                Ok(StopInfo {
                    exception: Some(code.0 as u32),
                    ..Self::stop_here(session, "exception")?
                })
            }
            DEBUG_EVENT_EXIT_PROCESS => Ok(StopInfo {
                // SAFETY: As above.
                exit_code: Some(unsafe { detail.exit.ExitCode }),
                ..Self::stop_here(session, "exited")?
            }),
            _ if stepping => Self::stop_here(session, "step"),
            other => Err(Error::new(
                codes::TARGET,
                format!("the target stopped for an unknown event (type {other:#x})"),
            )),
        }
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

    fn attach(&mut self, target: &Value) -> Result<(AttachInfo, Interrupter), Error> {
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
                let mut session = Self::create_session(false)?;
                session.live_process = true;
                // Without these options the engine stops the process neither
                // when it attaches nor when the process exits, so there would
                // be no stop to report.
                // SAFETY: Sets session flags; no pointers are involved.
                unsafe {
                    session
                        .control
                        .AddEngineOptions(DEBUG_ENGOPT_INITIAL_BREAK | DEBUG_ENGOPT_FINAL_BREAK)
                }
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

        Self::wait(&session, WAIT_TIMEOUT.as_millis() as u32)?;
        let stop = Self::stop_here(&session, "interrupt")?;
        let (arch, language_id) = Self::machine_identity(&session)?;
        let contexts = Self::query_contexts(&session)?;
        let interrupter = Interrupter(Interface::as_raw(&session.control));
        self.session = Some(session);

        let info = AttachInfo {
            arch,
            language_id,
            contexts,
            stop,
        };
        Ok((info, interrupter))
    }

    fn detach(&mut self) -> Result<(), Error> {
        if let Some(session) = &mut self.session {
            session.end()?;
        }
        self.session = None;
        Ok(())
    }

    fn read_registers(
        &mut self,
        context: u64,
        names: Option<&[String]>,
    ) -> Result<Vec<RegisterValue>, Error> {
        let session = self.require()?;
        Self::select_context(session, context)?;

        let selected: Vec<String> = match names {
            Some(list) => list.to_vec(),
            None => default_register_names(Self::machine_identity(session)?.0.as_str()),
        };

        let mut out = Vec::with_capacity(selected.len());
        for name in selected {
            let register = Self::find_register(session, &name)?;
            let mut value = DEBUG_VALUE::default();
            // SAFETY: Reads the register value into a zero-initialized DEBUG_VALUE.
            unsafe { session.regs.GetValue(register.index, &mut value) }
                .map_err(|e| dbg_err("GetValue", e))?;
            // SAFETY: Every value type is plain little-endian bytes from the
            // start of the union, and every bit pattern is a valid byte.
            let raw = u128::from_le_bytes(unsafe { value.Anonymous.VI8 });
            out.push(RegisterValue {
                name,
                bits: register.bits,
                value: format!("0x{:x}", raw & (u128::MAX >> (128 - register.bits))),
            });
        }
        Ok(out)
    }

    fn write_register(&mut self, context: u64, name: &str, value_hex: &str) -> Result<(), Error> {
        let session = self.require()?;
        let parsed = parse_register_value(value_hex)?;
        Self::select_context(session, context)?;
        let register = Self::find_register(session, name)?;
        // DbgEng would cut a wider value down and report success.
        if parsed > u128::MAX >> (128 - register.bits) {
            return Err(Error::new(
                codes::INVALID_PARAMS,
                format!(
                    "{value_hex} does not fit the {}-bit register `{name}`",
                    register.bits
                ),
            ));
        }
        let mut value = DEBUG_VALUE {
            Type: register.value_type,
            ..Default::default()
        };
        value.Anonymous.VI8 = parsed.to_le_bytes();
        // SAFETY: `value` holds a value of the register's own type.
        unsafe { session.regs.SetValue(register.index, &value) }.map_err(|e| dbg_err("SetValue", e))
    }

    fn find_register(session: &DbgEngSession, name: &str) -> Result<Register, Error> {
        let unsupported = || {
            Error::new(
                codes::UNSUPPORTED,
                format!("DbgEng cannot carry the whole value of register `{name}`"),
            )
        };
        if is_wider_than_a_value(name) {
            return Err(unsupported());
        }
        let c_name = cstr(name)?;
        // SAFETY: Resolves a register name to its DbgEng register index.
        let index = unsafe { session.regs.GetIndexByName(PCSTR(c_name.as_ptr().cast())) }
            .map_err(|e| dbg_err("GetIndexByName", e))?;
        let mut description = DEBUG_REGISTER_DESCRIPTION::default();
        // SAFETY: Writes only `description`; the name is not asked for.
        unsafe {
            session
                .regs
                .GetDescription(index, None, None, Some(&mut description))
        }
        .map_err(|e| dbg_err("GetDescription", e))?;
        // A sub-register such as `al` has the type of the register it is in.
        let bits = if description.Flags & DEBUG_REGISTER_SUB_REGISTER != 0 {
            Some(description.SubregLength)
        } else {
            value_bits(description.Type)
        };
        Ok(Register {
            index,
            value_type: description.Type,
            bits: bits
                .filter(|bits| (1..=128).contains(bits))
                .ok_or_else(unsupported)?,
        })
    }

    fn read_memory(
        &mut self,
        offset: u64,
        size: usize,
        space: MemorySpace,
        context: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        let session = self.require()?;
        if let Some(context) = context {
            Self::select_context(session, context)?;
        }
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
        context: Option<u64>,
    ) -> Result<(), Error> {
        let session = self.require()?;
        if let Some(context) = context {
            Self::select_context(session, context)?;
        }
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
        if req.space == MemorySpace::Physical {
            return Err(Error::new(
                codes::UNSUPPORTED,
                "DbgEng breakpoints take virtual addresses only",
            ));
        }
        // An execution breakpoint has no size of its own; 1 is what a debug
        // register needs for one.
        let size_fits = match req.kind.as_str() {
            "watch" => true,
            "hardware" => matches!(req.size, None | Some(1)),
            _ => req.size.is_none(),
        };
        if !size_fits {
            return Err(Error::new(
                codes::INVALID_PARAMS,
                format!("`size` does not apply to a `{}` breakpoint", req.kind),
            ));
        }
        // What a debug register watches for, or `None` for a breakpoint
        // instruction.
        let data = match req.kind.as_str() {
            "watch" => Some((
                req.size.unwrap_or(1),
                match req.access.as_deref() {
                    Some("r") => DEBUG_BREAK_READ,
                    Some("w") => DEBUG_BREAK_WRITE,
                    _ => DEBUG_BREAK_READ | DEBUG_BREAK_WRITE,
                },
            )),
            "hardware" => Some((1, DEBUG_BREAK_EXECUTE)),
            _ => None,
        };
        // The engine accepts more, then loses the target when it resumes.
        let registers_used = session
            .breakpoints
            .values()
            .filter(|(_, breakpoint)| breakpoint.kind != "software")
            .count();
        if data.is_some() && registers_used >= DEBUG_REGISTERS {
            return Err(Error::new(
                codes::RESOURCE_EXHAUSTED,
                format!("all {DEBUG_REGISTERS} debug registers are in use"),
            ));
        }
        let bp_type = if data.is_some() {
            DEBUG_BREAKPOINT_DATA
        } else {
            // A dump never resumes, and a kernel has no process to write to.
            if session.live_process {
                Self::check_patchable(session, req.address)?;
            }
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
            if let Some((size, access)) = data {
                bp.SetDataParameters(size, access)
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
            let base = unsafe { session.symbols.GetModuleByIndex(index) }
                .map_err(|e| dbg_err("GetModuleByIndex", e))?;
            let mut params = DEBUG_MODULE_PARAMETERS::default();
            // SAFETY: Writes parameters for module at `base`.
            unsafe {
                session
                    .symbols
                    .GetModuleParameters(1, Some(&base), 0, &mut params)
            }
            .map_err(|e| dbg_err("GetModuleParameters", e))?;
            let mut name_buf = vec![0u8; 256];
            let mut name_len = 0u32;
            // SAFETY: `name_buf` provides 256 writable bytes for the ANSI module name.
            let query = unsafe {
                session.symbols.GetModuleNameString(
                    DEBUG_MODNAME_MODULE,
                    index,
                    base,
                    Some(&mut name_buf),
                    Some(&mut name_len),
                )
            };
            let name = module_name(query, &name_buf, base)?;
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

/// The `arch` and SLEIGH `language_id` of the processor type DbgEng reports.
fn identify(machine: windows::core::Result<u32>) -> Result<(String, String), Error> {
    let machine = machine.map_err(|e| dbg_err("GetActualProcessorType", e))?;
    let (arch, language_id) = match machine {
        IMAGE_FILE_MACHINE_AMD64 => ("x86_64", "x86:LE:64:default"),
        IMAGE_FILE_MACHINE_I386 => ("x86", "x86:LE:32:default"),
        IMAGE_FILE_MACHINE_ARM64 => ("aarch64", "AARCH64:LE:64:v8A"),
        other => {
            return Err(Error::new(
                codes::UNSUPPORTED,
                format!("no `language_id` for processor type {other:#x}"),
            ))
        }
    };
    Ok((arch.into(), language_id.into()))
}

/// The module name DbgEng wrote into `buffer`.
fn module_name(
    query: windows::core::Result<()>,
    buffer: &[u8],
    base: u64,
) -> Result<String, Error> {
    query.map_err(|e| dbg_err(&format!("GetModuleNameString at {base:#x}"), e))?;
    let end = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
    Ok(String::from_utf8_lossy(&buffer[..end]).into_owned())
}

/// Whether `name` is a vector register wider than the 128 bits of a
/// `DEBUG_VALUE`. DbgEng gives such a register a 128-bit type all the same:
/// reading `ymm3` then returns something else than its value, and writing it
/// changes `xmm3` too. The halves `ymm3l` and `ymm3h` do fit.
fn is_wider_than_a_value(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    match name.strip_prefix("ymm") {
        Some(rest) => rest.parse::<u8>().is_ok(),
        None => name
            .strip_prefix("zmm")
            .is_some_and(|rest| !rest.contains('/')),
    }
}

/// The width of a `DEBUG_VALUE_*` type, if it has one that fits in 128 bits.
fn value_bits(value_type: u32) -> Option<u32> {
    Some(match value_type {
        DEBUG_VALUE_INT8 => 8,
        DEBUG_VALUE_INT16 => 16,
        DEBUG_VALUE_INT32 | DEBUG_VALUE_FLOAT32 => 32,
        DEBUG_VALUE_INT64 | DEBUG_VALUE_FLOAT64 | DEBUG_VALUE_VECTOR64 => 64,
        DEBUG_VALUE_FLOAT80 => 80,
        DEBUG_VALUE_FLOAT128 | DEBUG_VALUE_VECTOR128 => 128,
        _ => return None,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::E_FAIL;

    fn failed<T>() -> windows::core::Result<T> {
        Err(windows::core::Error::from(E_FAIL))
    }

    #[test]
    fn a_processor_that_cannot_be_read_is_not_guessed() {
        let error = identify(failed()).unwrap_err();
        assert_eq!(error.code, codes::TARGET, "{}", error.message);
    }

    #[test]
    fn a_processor_without_a_language_id_is_unsupported() {
        // ARM32 (`IMAGE_FILE_MACHINE_ARMNT`).
        let error = identify(Ok(0x01c4)).unwrap_err();
        assert_eq!(error.code, codes::UNSUPPORTED, "{}", error.message);
    }

    #[test]
    fn a_module_without_a_name_is_not_given_one() {
        let error = module_name(failed(), &[0; 8], 0x1000).unwrap_err();
        assert_eq!(error.code, codes::TARGET, "{}", error.message);
    }
}
