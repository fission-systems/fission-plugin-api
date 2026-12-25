//! Hold the `debug/1` types, the transcripts, the schema and the namespace
//! document together.

use fission_plugin_protocol::debug::*;
use fission_plugin_protocol::{codes, Error, HelloParams, HelloV1Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repository(path: &str) -> String {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

/// Every transcript line, with where it came from.
fn turns() -> Vec<(String, Value)> {
    let mut turns = Vec::new();
    for name in ["session", "native", "errors"] {
        let text = repository(&format!("tests/transcripts/debug/{name}.jsonl"));
        for (number, line) in text.lines().enumerate() {
            let turn = serde_json::from_str(line).unwrap();
            turns.push((format!("{name}.jsonl:{}", number + 1), turn));
        }
    }
    turns
}

/// `value` is a `T`, and `T` writes it back unchanged.
fn typed<T: DeserializeOwned + Serialize>(value: &Value, what: &str) {
    let typed: T =
        serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{what}: {e} in {value}"));
    assert_eq!(&serde_json::to_value(typed).unwrap(), value, "{what}");
}

type Check = fn(&Value, &str);

/// The params and result types of a method.
fn types(method: &str) -> (Check, Check) {
    macro_rules! pair {
        ($params:ty, $result:ty) => {
            (typed::<$params>, typed::<$result>)
        };
    }
    match method {
        "hello" => pair!(HelloParams, HelloV1Result),
        "$/shutdown" => pair!(NoParams, NoResult),
        "debug.capabilities" => pair!(NoParams, CapabilitiesResult),
        "debug.attach" => pair!(AttachParams, AttachResult),
        "debug.launch" => pair!(LaunchParams, LaunchResult),
        "debug.detach" | "debug.terminate" | "debug.interrupt" => pair!(NoParams, NoResult),
        "debug.continue" => pair!(ContinueParams, NoResult),
        "debug.step" => pair!(StepParams, StepResult),
        "debug.events.poll" => pair!(EventsPollParams, EventsPollResult),
        "debug.contexts.list" => pair!(NoParams, ContextsListResult),
        "debug.registers.read" => pair!(RegistersReadParams, RegistersReadResult),
        "debug.registers.write" => pair!(RegistersWriteParams, NoResult),
        "debug.memory.read" => pair!(MemoryReadParams, MemoryReadResult),
        "debug.memory.write" => pair!(MemoryWriteParams, NoResult),
        "debug.memory.allocate" => pair!(MemoryAllocateParams, MemoryAllocateResult),
        "debug.memory.free" => pair!(MemoryFreeParams, NoResult),
        "debug.memory.protection.get" => {
            pair!(MemoryProtectionGetParams, MemoryProtectionGetResult)
        }
        "debug.memory.protection.set" => pair!(MemoryProtectionSetParams, NoResult),
        "debug.breakpoint.set" => pair!(BreakpointSetParams, BreakpointSetResult),
        "debug.breakpoint.remove" => pair!(BreakpointRemoveParams, NoResult),
        "debug.breakpoint.list" => pair!(NoParams, BreakpointListResult),
        "debug.breakpoint.enable" => pair!(BreakpointEnableParams, BreakpointEnableResult),
        "debug.signal.get" | "debug.signal.discard" => pair!(NoParams, SignalResult),
        "debug.modules.list" => pair!(NoParams, ModulesListResult),
        "debug.modules.report" => pair!(NoParams, ModuleReport),
        "debug.modules.exports" => pair!(ModuleSymbolsParams, ModulesExportsResult),
        "debug.modules.imports" => pair!(ModuleSymbolsParams, ModulesImportsResult),
        "debug.identity" => pair!(IdentityParams, IdentityResult),
        other => panic!("no types for {other}"),
    }
}

#[test]
fn every_transcript_turn_matches_the_types() {
    for (at, turn) in turns() {
        let expect = &turn["expect"];
        let Some(send) = turn.get("send") else {
            assert_eq!(expect["method"], STOPPED, "{at}");
            typed::<Stop>(&expect["params"], &at);
            continue;
        };
        let method = send["method"].as_str().unwrap();
        let (params, result) = types(method);
        assert_eq!(send["id"], expect["id"], "{at}");
        if let Some(value) = expect.get("result") {
            params(&send["params"], &at);
            result(value, &at);
            continue;
        }
        let error: Error = serde_json::from_value(expect["error"].clone()).unwrap();
        assert!(codes::ALL.contains(&error.code.as_str()), "{at}");
        // A provider may refuse params that are not valid ones.
        if error.code != codes::INVALID_PARAMS {
            params(&send["params"], &at);
        }
    }
}

#[test]
fn an_event_holds_a_pulling_target_until_it_is_continued() {
    let mut held = false;
    for (at, turn) in turns() {
        if !at.starts_with("native.jsonl") {
            continue;
        }
        let result = &turn["expect"]["result"];
        match turn["send"]["method"].as_str().unwrap_or_default() {
            "debug.continue" | "debug.terminate" | "debug.detach" => held = false,
            "debug.step" if result["running"] == true => held = false,
            "debug.events.poll" => {
                assert!(!held, "{at}: a held target has no further event");
                let event = &result["event"];
                let over = ["exited", "detached"].map(Value::from);
                held = !event.is_null() && !over.contains(&event["stop"]["reason"]);
            }
            _ => {}
        }
    }
}

#[test]
fn the_built_in_transcript_answers_with_the_hosts_version() {
    let (at, hello) = turns()
        .into_iter()
        .find(|(at, _)| at == "native.jsonl:1")
        .unwrap();
    assert_eq!(
        hello["expect"]["result"]["peer"]["version"], hello["send"]["params"]["peer"]["version"],
        "{at}"
    );
}

#[test]
fn every_method_has_a_successful_transcript_turn() {
    let answered: BTreeSet<String> = turns()
        .iter()
        .filter(|(_, turn)| turn["expect"].get("result").is_some())
        .map(|(_, turn)| turn["send"]["method"].as_str().unwrap().to_owned())
        .filter(|method| method.starts_with("debug."))
        .collect();
    let methods: BTreeSet<String> = METHODS.iter().map(|m| (*m).to_owned()).collect();
    assert_eq!(answered, methods);
}

#[test]
fn every_method_has_a_schema() {
    let schema: Value =
        serde_json::from_str(&repository("schemas/debug/1/debug.schema.json")).unwrap();
    let defs = schema["$defs"].as_object().unwrap();
    for suffix in [".params", ".result"] {
        let described: BTreeSet<&str> = defs
            .keys()
            .filter_map(|name| name.strip_suffix(suffix))
            .collect();
        assert_eq!(described, METHODS.iter().copied().collect(), "{suffix}");
    }
}

#[test]
fn the_namespace_document_names_every_method() {
    let document = repository("docs/namespaces/debug.md");
    for method in METHODS {
        assert!(document.contains(&format!("`{method}`")), "{method}");
    }
}
