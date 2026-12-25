//! RFC 0001 v1 `debug/1` conformance tests over a deterministic fake target.

use fission_plugin_protocol::{
    codes, debug, Error, Outcome, Request, DEFAULT_MAX_FRAME_BYTES, VERSION_V0, VERSION_V1,
};
use fission_provider_windbg::{
    serve, AttachInfo, BreakpointInfo, BreakpointRequest, DebugContext, DebugProvider,
    DebugTargetBackend, FrameResult, MemorySpace, ModuleEntry, RegisterValue, StopInfo,
    DEBUG_METHODS, DEBUG_NOTIFICATIONS,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::mpsc::{channel, sync_channel, Sender};
use std::time::Duration;

/// How long a test lets the backend wait for a stop. The fake never waits.
const NO_WAIT: Duration = Duration::ZERO;

#[derive(Default)]
struct FakeTarget {
    memory: BTreeMap<(u8, u64), u8>,
    regs: BTreeMap<String, String>,
    bps: BTreeMap<u64, BreakpointInfo>,
    next_bp: u64,
    detach_calls: u32,
    detach_fails: bool,
    resume_fails: bool,
    /// What `step` answers instead of a completed step.
    step_error: Option<Error>,
    /// What the running target does next. Empty: it keeps running.
    next_stop: Option<Result<StopInfo, Error>>,
    interrupts: u32,
}

fn stop(reason: &str) -> StopInfo {
    StopInfo {
        reason: reason.into(),
        context: 0,
        pc: "0xfffff80010001000".into(),
        breakpoint: None,
        signal: None,
        exception: None,
        exit_code: None,
    }
}

impl FakeTarget {
    fn new() -> Self {
        let mut t = Self {
            next_bp: 1,
            ..Default::default()
        };
        t.regs.insert("rip".into(), "0xfffff80010001000".into());
        t.regs.insert("rax".into(), "0x42".into());
        for (i, b) in [0x90u8, 0xcc, 0xc3, 0x00].into_iter().enumerate() {
            t.memory.insert((0, 0x1000 + i as u64), b);
            t.memory.insert((1, 0x2000 + i as u64), b.wrapping_add(1));
        }
        t
    }
}

impl DebugTargetBackend for FakeTarget {
    fn attach(&mut self, _target: &Value) -> Result<AttachInfo, Error> {
        Ok(AttachInfo {
            arch: "x86_64".into(),
            language_id: "x86:LE:64:default".into(),
            contexts: vec![DebugContext {
                id: 0,
                kind: "cpu".into(),
                name: Some("cpu0".into()),
            }],
            stop: stop("interrupt"),
        })
    }

    fn detach(&mut self) -> Result<(), Error> {
        self.detach_calls += 1;
        if self.detach_fails {
            return Err(Error::new(codes::TARGET, "link lost"));
        }
        Ok(())
    }

    fn list_contexts(&mut self) -> Result<Vec<DebugContext>, Error> {
        Ok(vec![DebugContext {
            id: 0,
            kind: "cpu".into(),
            name: Some("cpu0".into()),
        }])
    }

    fn read_registers(
        &mut self,
        _context: u64,
        names: Option<&[String]>,
    ) -> Result<Vec<RegisterValue>, Error> {
        let mut out = Vec::new();
        for (k, v) in &self.regs {
            if names.is_none_or(|n| n.iter().any(|x| x == k)) {
                out.push(RegisterValue {
                    name: k.clone(),
                    bits: 64,
                    value: v.clone(),
                });
            }
        }
        Ok(out)
    }

    fn write_register(&mut self, _context: u64, name: &str, value_hex: &str) -> Result<(), Error> {
        self.regs.insert(name.into(), value_hex.into());
        Ok(())
    }

    fn read_memory(
        &mut self,
        address: u64,
        size: usize,
        space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        let key = if space == MemorySpace::Physical { 1 } else { 0 };
        let mut out = Vec::with_capacity(size);
        for i in 0..size {
            let b = self
                .memory
                .get(&(key, address + i as u64))
                .copied()
                .ok_or_else(|| Error::new(codes::UNMAPPED, "unmapped"))?;
            out.push(b);
        }
        Ok(out)
    }

    fn write_memory(
        &mut self,
        address: u64,
        bytes: &[u8],
        space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<(), Error> {
        let key = if space == MemorySpace::Physical { 1 } else { 0 };
        for (i, &b) in bytes.iter().enumerate() {
            self.memory.insert((key, address + i as u64), b);
        }
        Ok(())
    }

    fn set_breakpoint(&mut self, req: BreakpointRequest) -> Result<u64, Error> {
        let id = self.next_bp;
        self.next_bp += 1;
        self.bps.insert(
            id,
            BreakpointInfo {
                id,
                address: fission_plugin_protocol::address(req.address),
                kind: req.kind,
                enabled: true,
            },
        );
        Ok(id)
    }

    fn remove_breakpoint(&mut self, id: u64) -> Result<(), Error> {
        self.bps.remove(&id);
        Ok(())
    }

    fn list_breakpoints(&mut self) -> Result<Vec<BreakpointInfo>, Error> {
        Ok(self.bps.values().cloned().collect())
    }

    fn step(&mut self, context: u64, _over: bool) -> Result<StopInfo, Error> {
        match self.step_error.take() {
            Some(error) => Err(error),
            None => Ok(StopInfo {
                context,
                pc: "0xfffff80010001001".into(),
                ..stop("step")
            }),
        }
    }

    fn continue_exec(&mut self, _context: Option<u64>) -> Result<(), Error> {
        if self.resume_fails {
            return Err(Error::new(codes::TARGET, "nothing to run"));
        }
        Ok(())
    }

    fn poll_stop(&mut self, _timeout: Duration) -> Result<Option<StopInfo>, Error> {
        self.next_stop.take().transpose()
    }

    fn interrupt(&mut self) -> Result<(), Error> {
        self.interrupts += 1;
        self.next_stop = Some(Ok(stop("interrupt")));
        Ok(())
    }

    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, Error> {
        Ok(vec![ModuleEntry {
            name: "ntoskrnl.exe".into(),
            base: "0xfffff80010000000".into(),
            size: 0x1046000,
            path: None,
        }])
    }
}

fn req(id: u64, method: &str, params: Value) -> Request {
    Request {
        version: VERSION_V1,
        id,
        method: method.into(),
        params,
    }
}

fn hello_v1() -> Request {
    req(
        0,
        "hello",
        json!({
            "protocol": {"min": 1, "max": 1},
            "peer": {"name": "fission_cli", "version": "1.2.0"},
            "wants": [{"namespace": "debug", "versions": [1]}],
            "offers": [],
            "limits": {"max_frame_bytes": 1048576, "max_in_flight": 1}
        }),
    )
}

#[test]
fn rejects_v0_and_non_hello_first_message() {
    let mut p = DebugProvider::new(FakeTarget::new());
    let v0 = p.handle_request(&Request {
        version: VERSION_V0,
        id: 0,
        method: "hello".into(),
        params: json!({}),
    });
    assert!(v0.close_after_response);
    match v0.response.outcome {
        Outcome::Err { error } => assert_eq!(error.code, codes::VERSION_MISMATCH),
        other => panic!("expected version_mismatch, got {other:?}"),
    }

    let non_hello = p.handle_request(&req(1, "debug.modules.list", json!({})));
    assert!(non_hello.close_after_response);
    match non_hello.response.outcome {
        Outcome::Err { error } => assert_eq!(error.code, codes::INVALID_PARAMS),
        other => panic!("expected invalid_params, got {other:?}"),
    }
}

#[test]
fn full_debug_v1_kernel_lifecycle_and_negative_controls() {
    let mut p = DebugProvider::new(FakeTarget::new());
    let hello = p.handle_request(&hello_v1());
    assert!(!hello.close_after_response);
    assert!(matches!(hello.response.outcome, Outcome::Ok { .. }));

    // Negative control: memory read before attach is bad_state.
    let pre_read = p.handle_request(&req(
        1,
        "debug.memory.read",
        json!({"address": "0x1000", "size": 4}),
    ));
    match pre_read.response.outcome {
        Outcome::Err { error } => assert_eq!(error.code, codes::BAD_STATE),
        other => panic!("expected bad_state, got {other:?}"),
    }

    // Attach to KDNET kernel target.
    let attach = p.handle_request(&req(
        2,
        "debug.attach",
        json!({"target": {"kind": "kdnet", "connection": "net:port=50000,key=1.2.3.4"}}),
    ));
    match attach.response.outcome {
        Outcome::Ok { result } => assert_eq!(result["language_id"], "x86:LE:64:default"),
        other => panic!("attach failed: {other:?}"),
    }

    // Virtual and physical reads + strict lowercase hex write.
    let vmem = p.handle_request(&req(
        3,
        "debug.memory.read",
        json!({"address": "0x1000", "size": 4}),
    ));
    match vmem.response.outcome {
        Outcome::Ok { result } => assert_eq!(result["bytes"], "90ccc300"),
        other => panic!("vmem failed: {other:?}"),
    }
    let pmem = p.handle_request(&req(
        4,
        "debug.memory.read",
        json!({"address": "0x2000", "size": 4, "space": "physical"}),
    ));
    match pmem.response.outcome {
        Outcome::Ok { result } => assert_eq!(result["bytes"], "91cdc401"),
        other => panic!("pmem failed: {other:?}"),
    }
    assert!(matches!(
        p.handle_request(&req(
            5,
            "debug.memory.write",
            json!({"address": "0x1000", "bytes": "4889e5"})
        ))
        .response
        .outcome,
        Outcome::Ok { .. }
    ));

    // Register R/W, breakpoint, step, continue -> debug.stopped notification, modules, detach.
    assert!(matches!(
        p.handle_request(&req(
            6,
            "debug.registers.write",
            json!({"context": 0, "name": "rax", "value": "0x1337"})
        ))
        .response
        .outcome,
        Outcome::Ok { .. }
    ));
    let bp = p.handle_request(&req(
        7,
        "debug.breakpoint.set",
        json!({"address": "0xfffff80010001000", "kind": "software"}),
    ));
    let bp_id = match bp.response.outcome {
        Outcome::Ok { result } => result["id"].as_u64().unwrap(),
        other => panic!("bp set failed: {other:?}"),
    };
    assert_eq!(bp_id, 1);

    p.backend_mut().next_stop = Some(Ok(StopInfo {
        breakpoint: Some(bp_id),
        ..stop("breakpoint")
    }));
    let cont = p.handle_request(&req(8, "debug.continue", json!({})));
    assert_eq!(ok(cont.response.outcome), json!({}));
    let stopped = only_frame(p.poll(NO_WAIT));
    assert_eq!(stopped["params"]["reason"], "breakpoint");
    assert_eq!(stopped["params"]["breakpoint"], bp_id);

    let mods = p.handle_request(&req(9, "debug.modules.list", json!({})));
    match mods.response.outcome {
        Outcome::Ok { result } => assert_eq!(result[0]["name"], "ntoskrnl.exe"),
        other => panic!("modules failed: {other:?}"),
    }

    assert!(matches!(
        p.handle_request(&req(10, "debug.detach", json!({})))
            .response
            .outcome,
        Outcome::Ok { .. }
    ));
}

fn ok(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Ok { result } => result,
        Outcome::Err { error } => panic!("expected a result, got {error:?}"),
    }
}

fn error_code(outcome: Outcome) -> String {
    match outcome {
        Outcome::Err { error } => error.code,
        Outcome::Ok { result } => panic!("expected an error, got {result}"),
    }
}

/// A session past `hello`, and the `hello` result.
fn session() -> (DebugProvider<FakeTarget>, Value) {
    let mut p = DebugProvider::new(FakeTarget::new());
    let hello = ok(p.handle_request(&hello_v1()).response.outcome);
    (p, hello)
}

fn attached_session() -> (DebugProvider<FakeTarget>, Value) {
    let (mut p, hello) = session();
    let attach = req(1, "debug.attach", json!({"target": {"kind": "pid"}}));
    ok(p.handle_request(&attach).response.outcome);
    (p, hello)
}

#[test]
fn hello_capabilities_list_every_method_name() {
    let (_, hello) = session();
    assert_eq!(hello["capabilities"], json!(DEBUG_METHODS));
    assert_eq!(hello["capabilities"], hello["namespaces"][0]["methods"]);
}

#[test]
fn hello_limits_are_what_the_provider_accepts_not_an_echo_of_the_peer() {
    let mut p = DebugProvider::new(FakeTarget::new());
    let mut hello = hello_v1();
    hello.params["limits"]["max_frame_bytes"] = json!(4096);
    let result = ok(p.handle_request(&hello).response.outcome);
    assert_eq!(
        result["limits"]["max_frame_bytes"],
        json!(DEFAULT_MAX_FRAME_BYTES)
    );
}

#[test]
fn hello_rejects_zero_limits() {
    for limit in ["max_frame_bytes", "max_in_flight"] {
        let mut p = DebugProvider::new(FakeTarget::new());
        let mut hello = hello_v1();
        hello.params["limits"][limit] = json!(0);
        let result = p.handle_request(&hello);
        assert!(result.close_after_response, "{limit}");
        assert_eq!(
            error_code(result.response.outcome),
            codes::INVALID_PARAMS,
            "{limit}"
        );
    }
}

#[test]
fn a_second_hello_is_bad_state() {
    let (mut p, _) = session();
    let again = p.handle_request(&hello_v1());
    assert!(!again.close_after_response);
    assert_eq!(error_code(again.response.outcome), codes::BAD_STATE);
}

#[test]
fn every_advertised_method_is_in_the_contract() {
    for method in DEBUG_METHODS {
        assert!(debug::METHODS.contains(method), "{method}");
    }
    assert_eq!(DEBUG_NOTIFICATIONS, [debug::STOPPED]);
}

#[test]
fn a_step_param_it_does_not_advertise_is_refused() {
    let (mut p, hello) = attached_session();
    assert_eq!(
        hello["namespaces"][0]["features"].get("step_out"),
        None,
        "this provider advertises step_out now"
    );
    let step = json!({"context": 0, "out": true});
    let result = p.handle_request(&req(2, "debug.step", step));
    assert_eq!(error_code(result.response.outcome), codes::INVALID_PARAMS);
}

#[test]
fn its_answers_parse_as_the_contract_types() {
    fn typed<T: DeserializeOwned>(value: Value) {
        serde_json::from_value::<T>(value.clone()).unwrap_or_else(|e| panic!("{e}: {value}"));
    }
    let (mut p, _) = session();
    let mut call = |method: &str, params: Value| {
        ok(p.handle_request(&req(1, method, params)).response.outcome)
    };
    typed::<debug::AttachResult>(call("debug.attach", json!({"target": {"kind": "pid"}})));
    typed::<debug::ContextsListResult>(call("debug.contexts.list", json!({})));
    typed::<debug::RegistersReadResult>(call("debug.registers.read", json!({"context": 0})));
    let read = json!({"address": "0x1000", "size": 4});
    typed::<debug::MemoryReadResult>(call("debug.memory.read", read));
    let set = json!({"address": "0x1000", "kind": "software"});
    typed::<debug::BreakpointSetResult>(call("debug.breakpoint.set", set));
    typed::<debug::BreakpointListResult>(call("debug.breakpoint.list", json!({})));
    typed::<debug::StepResult>(call("debug.step", json!({"context": 0})));
    typed::<debug::ModulesListResult>(call("debug.modules.list", json!({})));
    typed::<debug::NoResult>(call("debug.continue", json!({})));
    typed::<debug::NoResult>(call("debug.interrupt", json!({})));
    let stopped = only_frame(p.poll(NO_WAIT));
    assert_eq!(stopped["method"], debug::STOPPED);
    typed::<debug::Stop>(stopped["params"].clone());
}

#[test]
fn every_method_rejects_an_unknown_parameter() {
    let (mut p, _) = attached_session();
    for method in DEBUG_METHODS.iter().chain(&["$/shutdown"]) {
        let result = p.handle_request(&req(2, method, json!({"future_flag": true})));
        match result.response.outcome {
            Outcome::Err { error } => {
                assert_eq!(error.code, codes::INVALID_PARAMS, "{method}");
                assert!(error.message.contains("future_flag"), "{method}: {error:?}");
            }
            other => panic!("{method} accepted an unknown parameter: {other:?}"),
        }
    }
}

#[test]
fn a_write_with_an_unknown_flag_leaves_memory_unchanged() {
    let (mut p, _) = attached_session();
    let write = json!({"address": "0x1000", "bytes": "00", "verify": true});
    let result = p.handle_request(&req(2, "debug.memory.write", write));
    assert_eq!(error_code(result.response.outcome), codes::INVALID_PARAMS);
    assert_eq!(p.backend().memory[&(0, 0x1000)], 0x90);
}

#[test]
fn access_is_only_for_watchpoints() {
    let (mut p, _) = attached_session();
    for kind in ["software", "hardware"] {
        let set = json!({"address": "0x1000", "kind": kind, "access": "w"});
        let result = p.handle_request(&req(2, "debug.breakpoint.set", set));
        match result.response.outcome {
            Outcome::Err { error } => {
                assert_eq!(error.code, codes::INVALID_PARAMS, "{kind}");
                assert!(error.message.contains("access"), "{kind}: {error:?}");
            }
            other => panic!("{kind} accepted `access`: {other:?}"),
        }
    }
    assert!(p.backend().bps.is_empty());
}

#[test]
fn a_register_value_can_be_as_wide_as_a_vector_register() {
    let (mut p, _) = attached_session();
    let wide = "0x112233445566778899aabbccddeeff00";
    let write = json!({"context": 0, "name": "xmm0", "value": wide});
    ok(p.handle_request(&req(2, "debug.registers.write", write))
        .response
        .outcome);
    assert_eq!(p.backend().regs["xmm0"], wide);
    // Wider than any register, or not canonical lowercase hex.
    for bad in [
        "0x100000000000000000000000000000000",
        "0x01",
        "0xA",
        "0x+1",
        "12",
    ] {
        let write = json!({"context": 0, "name": "rax", "value": bad});
        let result = p.handle_request(&req(3, "debug.registers.write", write));
        assert_eq!(
            error_code(result.response.outcome),
            codes::INVALID_PARAMS,
            "{bad}"
        );
    }
    assert_eq!(p.backend().regs["rax"], "0x42");
}

#[test]
fn step_rejects_a_non_boolean_over() {
    let (mut p, _) = attached_session();
    let step = json!({"context": 0, "over": "yes"});
    let result = p.handle_request(&req(2, "debug.step", step));
    assert_eq!(error_code(result.response.outcome), codes::INVALID_PARAMS);
}

#[test]
fn a_max_read_response_fits_the_default_frame_cap() {
    let (mut p, hello) = attached_session();
    let max_read = hello["namespaces"][0]["features"]["max_read"]
        .as_u64()
        .unwrap();
    let base = 0x10_0000;
    p.backend_mut()
        .write_memory(
            base,
            &vec![0xff; max_read as usize + 1],
            MemorySpace::Virtual,
            None,
        )
        .unwrap();

    let mut read = |size: u64| {
        let params = json!({"address": "0x100000", "size": size});
        p.handle_request(&req(u64::MAX, "debug.memory.read", params))
            .response
    };
    let largest = read(max_read);
    let frame = serde_json::to_vec(&largest).unwrap();
    assert!(
        frame.len() <= DEFAULT_MAX_FRAME_BYTES as usize,
        "a {max_read}-byte read needs a {}-byte frame",
        frame.len()
    );
    assert_eq!(
        ok(largest.outcome)["bytes"].as_str().unwrap().len(),
        max_read as usize * 2
    );
    assert_eq!(
        error_code(read(max_read + 1).outcome),
        codes::RESOURCE_EXHAUSTED
    );
}

#[test]
fn shutdown_detaches_the_target_then_closes() {
    let (mut p, _) = attached_session();
    let result = p.handle_request(&req(2, "$/shutdown", json!({})));
    assert_eq!(ok(result.response.outcome), json!({}));
    assert!(result.close_after_response);
    assert_eq!(p.backend().detach_calls, 1);
}

#[test]
fn shutdown_without_a_target_does_not_touch_the_backend() {
    let (mut p, _) = session();
    let result = p.handle_request(&req(1, "$/shutdown", json!({})));
    assert_eq!(ok(result.response.outcome), json!({}));
    assert!(result.close_after_response);
    assert_eq!(p.backend().detach_calls, 0);
}

#[test]
fn shutdown_reports_a_failed_detach_and_keeps_the_session() {
    let (mut p, _) = attached_session();
    p.backend_mut().detach_fails = true;
    let result = p.handle_request(&req(2, "$/shutdown", json!({})));
    assert_eq!(error_code(result.response.outcome), codes::TARGET);
    assert!(!result.close_after_response);
}

/// The message in the single frame of a result that keeps the session.
fn only_frame(result: FrameResult) -> Value {
    assert!(!result.close);
    assert_eq!(result.frames.len(), 1, "{result:?}");
    serde_json::from_slice(&result.frames[0]).unwrap()
}

fn running_session() -> DebugProvider<FakeTarget> {
    let (mut p, _) = attached_session();
    let resumed = p.handle_request(&req(2, "debug.continue", json!({})));
    assert_eq!(ok(resumed.response.outcome), json!({}));
    assert!(p.is_running());
    p
}

#[test]
fn a_running_target_sends_exactly_one_stopped_when_it_stops() {
    let mut p = running_session();
    for _ in 0..3 {
        assert_eq!(p.poll(NO_WAIT), FrameResult::default());
    }
    p.backend_mut().next_stop = Some(Ok(stop("breakpoint")));
    assert_eq!(
        only_frame(p.poll(NO_WAIT)),
        json!({
            "version": 1, "method": "debug.stopped",
            "params": {"reason": "breakpoint", "context": 0, "pc": "0xfffff80010001000"},
        })
    );
    assert!(!p.is_running());
    // Whatever the backend would say next, a stopped target is not polled.
    p.backend_mut().next_stop = Some(Ok(stop("breakpoint")));
    assert_eq!(p.poll(NO_WAIT), FrameResult::default());
    let read = json!({"address": "0x1000", "size": 1});
    ok(p.handle_request(&req(3, "debug.memory.read", read))
        .response
        .outcome);
}

#[test]
fn methods_that_need_a_stopped_target_are_bad_state_while_it_runs() {
    let mut p = running_session();
    let breakpoint = json!({"address": "0x1000", "kind": "software"});
    for (method, params) in [
        ("debug.attach", json!({"target": {"kind": "pid"}})),
        ("debug.contexts.list", json!({})),
        ("debug.registers.read", json!({"context": 0})),
        (
            "debug.registers.write",
            json!({"context": 0, "name": "rax", "value": "0x1"}),
        ),
        ("debug.memory.read", json!({"address": "0x1000", "size": 1})),
        (
            "debug.memory.write",
            json!({"address": "0x1000", "bytes": "00"}),
        ),
        ("debug.breakpoint.set", breakpoint),
        ("debug.breakpoint.remove", json!({"id": 1})),
        ("debug.breakpoint.list", json!({})),
        ("debug.step", json!({"context": 0})),
        ("debug.continue", json!({})),
        ("debug.modules.list", json!({})),
    ] {
        let result = p.handle_request(&req(3, method, params));
        assert_eq!(
            error_code(result.response.outcome),
            codes::BAD_STATE,
            "{method}"
        );
        assert!(p.is_running(), "{method}");
    }
}

#[test]
fn interrupt_answers_first_and_the_stop_follows() {
    let mut p = running_session();
    let result = p.handle_request(&req(3, "debug.interrupt", json!({})));
    assert_eq!(ok(result.response.outcome), json!({}));
    assert!(p.is_running());
    let stopped = only_frame(p.poll(NO_WAIT));
    assert_eq!(stopped["method"], "debug.stopped");
    assert_eq!(stopped["params"]["reason"], "interrupt");
}

#[test]
fn detaching_a_running_target_is_not_followed_by_a_stop() {
    let mut p = running_session();
    let result = p.handle_request(&req(3, "debug.detach", json!({})));
    assert_eq!(ok(result.response.outcome), json!({}));
    assert!(!p.is_running());
    assert_eq!(p.backend().detach_calls, 1);
    assert_eq!(p.poll(NO_WAIT), FrameResult::default());
}

#[test]
fn interrupting_a_target_that_does_not_run_is_bad_state() {
    let (mut detached, _) = session();
    let (mut stopped, _) = attached_session();
    for p in [&mut detached, &mut stopped] {
        // `{}` would promise a `debug.stopped` that never comes.
        let result = p.handle_request(&req(2, "debug.interrupt", json!({})));
        assert_eq!(error_code(result.response.outcome), codes::BAD_STATE);
        assert_eq!(p.backend().interrupts, 0);
    }
}

#[test]
fn a_failed_continue_leaves_the_target_stopped() {
    let (mut p, _) = attached_session();
    p.backend_mut().resume_fails = true;
    let result = p.handle_request(&req(2, "debug.continue", json!({})));
    assert_eq!(error_code(result.response.outcome), codes::TARGET);
    assert!(!p.is_running());
    let list = p.handle_request(&req(3, "debug.contexts.list", json!({})));
    ok(list.response.outcome);
}

#[test]
fn a_target_that_exits_while_running_can_be_followed_by_another() {
    let mut p = running_session();
    p.backend_mut().next_stop = Some(Ok(StopInfo {
        exit_code: Some(7),
        ..stop("exited")
    }));
    let stopped = only_frame(p.poll(NO_WAIT));
    assert_eq!(stopped["params"]["reason"], "exited");
    assert_eq!(stopped["params"]["exit_code"], 7);
    let list = p.handle_request(&req(3, "debug.contexts.list", json!({})));
    assert_eq!(error_code(list.response.outcome), codes::BAD_STATE);
    let attach = req(4, "debug.attach", json!({"target": {"kind": "pid"}}));
    ok(p.handle_request(&attach).response.outcome);
}

#[test]
fn losing_a_running_target_ends_the_session_without_a_made_up_stop() {
    let mut p = running_session();
    p.backend_mut().next_stop = Some(Err(Error::new(codes::TARGET, "link lost")));
    let result = p.poll(NO_WAIT);
    assert!(result.close);
    assert!(result.frames.is_empty(), "{result:?}");
}

#[test]
fn a_step_that_does_not_finish_leaves_the_target_running() {
    let (mut p, _) = attached_session();
    p.backend_mut().step_error = Some(Error::new(codes::TIMEOUT, "still running"));
    let step = p.handle_request(&req(2, "debug.step", json!({"context": 0})));
    assert_eq!(error_code(step.response.outcome), codes::TIMEOUT);
    assert!(p.is_running());
    p.backend_mut().next_stop = Some(Ok(stop("step")));
    assert_eq!(only_frame(p.poll(NO_WAIT))["params"]["reason"], "step");
}

#[test]
fn a_step_that_fails_leaves_the_target_stopped() {
    let (mut p, _) = attached_session();
    p.backend_mut().step_error = Some(Error::new(codes::TARGET, "no such thread"));
    let step = p.handle_request(&req(2, "debug.step", json!({"context": 9})));
    assert_eq!(error_code(step.response.outcome), codes::TARGET);
    assert!(!p.is_running());
}

/// Sends every line written to it.
struct Lines(Sender<Value>);

impl Write for Lines {
    fn write(&mut self, frame: &[u8]) -> std::io::Result<usize> {
        self.0.send(serde_json::from_slice(frame)?).unwrap();
        Ok(frame.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn serve_answers_requests_while_the_target_runs() {
    let (input, requests) = sync_channel(0);
    let (sender, output) = channel();
    let server = std::thread::spawn(move || {
        let mut provider = DebugProvider::new(FakeTarget::new());
        serve(&mut provider, &requests, &mut Lines(sender)).unwrap();
        provider.backend().interrupts
    });
    let send = |request: Request| {
        input
            .send(serde_json::to_string(&request).unwrap())
            .unwrap()
    };
    let receive = || output.recv_timeout(Duration::from_secs(10)).unwrap();

    send(hello_v1());
    receive();
    send(req(1, "debug.attach", json!({"target": {"kind": "pid"}})));
    receive();
    send(req(2, "debug.continue", json!({})));
    assert_eq!(receive(), json!({"version": 1, "id": 2, "result": {}}));
    send(req(3, "debug.contexts.list", json!({})));
    assert_eq!(receive()["error"]["code"], "bad_state");
    send(req(4, "debug.interrupt", json!({})));
    assert_eq!(receive(), json!({"version": 1, "id": 4, "result": {}}));
    assert_eq!(receive()["params"]["reason"], "interrupt");
    send(req(5, "debug.contexts.list", json!({})));
    assert_eq!(receive()["result"][0]["id"], 0);

    // The peer goes away while the target runs again.
    send(req(6, "debug.continue", json!({})));
    receive();
    drop(input);
    assert_eq!(server.join().unwrap(), 1);
}
