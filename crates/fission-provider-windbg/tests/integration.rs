//! RFC 0001 v1 `debug/1` conformance tests over a deterministic fake target.

use fission_plugin_protocol::{codes, Outcome, Request, VERSION_V0, VERSION_V1};
use fission_provider_windbg::{
    AttachInfo, BreakpointInfo, BreakpointRequest, DebugContext, DebugProvider, DebugTargetBackend,
    MemorySpace, ModuleEntry, RegisterValue, StopInfo,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
struct FakeTarget {
    memory: BTreeMap<(u8, u64), u8>,
    regs: BTreeMap<String, String>,
    bps: BTreeMap<u64, BreakpointInfo>,
    next_bp: u64,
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
    fn attach(&mut self, _target: &Value) -> Result<AttachInfo, fission_plugin_protocol::Error> {
        Ok(AttachInfo {
            arch: "x86_64".into(),
            language_id: "x86:LE:64:default".into(),
            contexts: vec![DebugContext {
                id: 0,
                kind: "cpu".into(),
                name: Some("cpu0".into()),
            }],
            stop: StopInfo {
                reason: "interrupt".into(),
                context: 0,
                pc: "0xfffff80010001000".into(),
                breakpoint: None,
                signal: None,
                exception: None,
                exit_code: None,
            },
        })
    }

    fn detach(&mut self) -> Result<(), fission_plugin_protocol::Error> {
        Ok(())
    }

    fn list_contexts(&mut self) -> Result<Vec<DebugContext>, fission_plugin_protocol::Error> {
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
    ) -> Result<Vec<RegisterValue>, fission_plugin_protocol::Error> {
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

    fn write_register(
        &mut self,
        _context: u64,
        name: &str,
        value_hex: &str,
    ) -> Result<(), fission_plugin_protocol::Error> {
        self.regs.insert(name.into(), value_hex.into());
        Ok(())
    }

    fn read_memory(
        &mut self,
        address: u64,
        size: usize,
        space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<Vec<u8>, fission_plugin_protocol::Error> {
        let key = if space == MemorySpace::Physical { 1 } else { 0 };
        let mut out = Vec::with_capacity(size);
        for i in 0..size {
            let b = self
                .memory
                .get(&(key, address + i as u64))
                .copied()
                .ok_or_else(|| fission_plugin_protocol::Error::new(codes::UNMAPPED, "unmapped"))?;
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
    ) -> Result<(), fission_plugin_protocol::Error> {
        let key = if space == MemorySpace::Physical { 1 } else { 0 };
        for (i, &b) in bytes.iter().enumerate() {
            self.memory.insert((key, address + i as u64), b);
        }
        Ok(())
    }

    fn set_breakpoint(
        &mut self,
        req: BreakpointRequest,
    ) -> Result<u64, fission_plugin_protocol::Error> {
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

    fn remove_breakpoint(&mut self, id: u64) -> Result<(), fission_plugin_protocol::Error> {
        self.bps.remove(&id);
        Ok(())
    }

    fn list_breakpoints(&mut self) -> Result<Vec<BreakpointInfo>, fission_plugin_protocol::Error> {
        Ok(self.bps.values().cloned().collect())
    }

    fn step(
        &mut self,
        context: u64,
        _over: bool,
    ) -> Result<StopInfo, fission_plugin_protocol::Error> {
        Ok(StopInfo {
            reason: "step".into(),
            context,
            pc: "0xfffff80010001001".into(),
            breakpoint: None,
            signal: None,
            exception: None,
            exit_code: None,
        })
    }

    fn continue_exec(
        &mut self,
        context: Option<u64>,
    ) -> Result<Option<StopInfo>, fission_plugin_protocol::Error> {
        Ok(Some(StopInfo {
            reason: "breakpoint".into(),
            context: context.unwrap_or(0),
            pc: "0xfffff80010001000".into(),
            breakpoint: Some(1),
            signal: None,
            exception: None,
            exit_code: None,
        }))
    }

    fn interrupt(&mut self) -> Result<Option<StopInfo>, fission_plugin_protocol::Error> {
        Ok(Some(StopInfo {
            reason: "interrupt".into(),
            context: 0,
            pc: "0xfffff80010001000".into(),
            breakpoint: None,
            signal: None,
            exception: None,
            exit_code: None,
        }))
    }

    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, fission_plugin_protocol::Error> {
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

    let cont = p.handle_request(&req(8, "debug.continue", json!({})));
    assert!(matches!(cont.response.outcome, Outcome::Ok { .. }));
    assert_eq!(cont.notifications.len(), 1);
    assert_eq!(cont.notifications[0].method, "debug.stopped");
    assert_eq!(cont.notifications[0].params["reason"], "breakpoint");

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
