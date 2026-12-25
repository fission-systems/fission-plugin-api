//! The behaviour of the `debug/1` types that a peer relies on.

use fission_plugin_protocol::debug::{
    AttachResult, Breakpoint, ContextId, Event, ModuleReport, StepParams, StepResult, Stop, METHODS,
};
use serde_json::{json, Value};

#[test]
fn a_param_the_method_does_not_take_is_rejected() {
    let params = json!({"context": 1, "verify": true});
    assert!(serde_json::from_value::<StepParams>(params).is_err());
}

#[test]
fn a_context_id_comes_back_unchanged() {
    for wire in [json!("cpu:0"), json!(7)] {
        let id: ContextId = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(id).unwrap(), wire);
    }
}

#[test]
fn a_running_answer_and_a_stop_are_not_confused() {
    let running: StepResult = serde_json::from_value(json!({"running": true})).unwrap();
    assert!(matches!(running, StepResult::Running { running: true }));

    let stop = json!({"reason": "step", "context": 1, "pc": "0x401000"});
    let stopped: StepResult = serde_json::from_value(stop.clone()).unwrap();
    assert!(matches!(stopped, StepResult::Stopped(Stop { ref reason, .. }) if reason == "step"));
    assert_eq!(serde_json::to_value(stopped).unwrap(), stop);
}

#[test]
fn an_unknown_event_type_is_tolerated() {
    let event: Event =
        serde_json::from_value(json!({"type": "firmware_reset", "code": 3})).unwrap();
    assert!(matches!(event, Event::Unknown));
}

#[test]
fn a_module_report_keeps_its_nulls() {
    let wire: Value = json!({
        "schema_version": 1,
        "pid": 42,
        "completeness": "partial",
        "modules": [{
            "path": "/bin/true", "name": "true", "device": null, "inode": null,
            "mappings": [{
                "runtime_start": "0x400000", "runtime_end": "0x401000",
                "file_offset": null, "permissions": null, "path": null
            }],
            "address_transform": {"status": "unavailable", "reason": "no headers"}
        }],
        "other_mappings": [],
        "diagnostics": []
    });
    let report: ModuleReport = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(report).unwrap(), wire);
}

#[test]
fn an_attach_that_leaves_the_target_running_has_no_stop() {
    let wire = json!({"arch": "x86_64", "language_id": "x86:LE:64:default", "contexts": []});
    let attach: AttachResult = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(attach).unwrap(), wire);
}

#[test]
fn an_exit_stop_needs_no_context_or_pc() {
    let wire = json!({"reason": "exited", "exit_code": 3});
    let stop: Stop = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(stop).unwrap(), wire);
}

#[test]
fn a_listed_breakpoint_keeps_its_hits_and_temporary_mark() {
    let wire = json!({
        "id": 1, "address": "0x401000", "kind": "software", "enabled": true,
        "hits": 2, "temporary": true
    });
    let breakpoint: Breakpoint = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(breakpoint).unwrap(), wire);
}

#[test]
fn every_method_name_is_in_the_namespace_and_listed_once() {
    assert_eq!(METHODS.len(), 29);
    let mut names = METHODS.to_vec();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), METHODS.len());
    assert!(METHODS.iter().all(|name| name.starts_with("debug.")));
}
