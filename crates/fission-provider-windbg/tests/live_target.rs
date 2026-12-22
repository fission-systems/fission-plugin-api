//! Whether the provider really lets go of a live process, checked through the
//! real binary and DbgEng. The debuggee is this test binary, started again.
#![cfg(target_os = "windows")]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Debug::IsDebuggerPresent;

const TARGET_ENV: &str = "FISSION_WINDBG_LIVE_TARGET";
/// Longer than the provider's own 30 s wait for an event.
const TIMEOUT: Duration = Duration::from_secs(45);
/// The target beats every 20 ms, so this much silence means it is frozen.
const SILENCE: Duration = Duration::from_millis(500);

#[inline(never)]
extern "C" fn beat(number: u64) {
    // SAFETY: IsDebuggerPresent takes no arguments and only reads the PEB.
    let debugged = unsafe { IsDebuggerPresent() }.as_bool();
    println!("beat {number} {debugged}");
}

/// The debuggee, not a test: `Target::start` runs it in a new process.
#[test]
#[ignore = "helper process for the other tests"]
fn target_process() {
    if std::env::var_os(TARGET_ENV).is_none() {
        return;
    }
    println!("beat_at {:#x}", beat as extern "C" fn(u64) as usize);
    // Bounded, so a target that outlives a crashed test still exits.
    for number in 0..6000 {
        beat(number);
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn lines(stream: impl Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

struct Target {
    child: Child,
    lines: Receiver<String>,
    beat_at: String,
}

impl Target {
    fn start() -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "target_process", "--ignored", "--nocapture"])
            .env(TARGET_ENV, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = lines(child.stdout.take().unwrap());
        let beat_at = loop {
            let line = lines.recv_timeout(TIMEOUT).expect("the target starts");
            if let Some((_, address)) = line.split_once("beat_at ") {
                break address.to_string();
            }
        };
        Self {
            child,
            lines,
            beat_at,
        }
    }

    /// Read every beat already sent, and fail unless the target is frozen.
    fn assert_frozen(&self) {
        let deadline = Instant::now() + TIMEOUT;
        while self.lines.recv_timeout(SILENCE).is_ok() {
            assert!(Instant::now() < deadline, "the target never stopped");
        }
    }

    /// The target runs again and no debugger is attached to it. The beats it
    /// sent before attaching must already be read; `Provider::attach` does.
    fn assert_released(&mut self) {
        let deadline = Instant::now() + TIMEOUT;
        let mut free_beats = 0;
        while free_beats < 5 {
            let line = self.lines.recv_timeout(TIMEOUT).unwrap_or_else(|error| {
                std::thread::sleep(SILENCE); // Let a dying process finish.
                panic!(
                    "the target sent no beat ({error}); exit status {:?}",
                    self.child.try_wait().unwrap()
                )
            });
            // Beats sent while it ran under the debugger may still be queued.
            free_beats = if line.ends_with(" false") {
                free_beats + 1
            } else {
                0
            };
            assert!(Instant::now() < deadline, "still being debugged: {line}");
        }
        assert_eq!(self.child.try_wait().unwrap(), None, "the target exited");
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Provider {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
}

impl Provider {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fission-provider-windbg"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut provider = Self {
            stdin: child.stdin.take(),
            lines: lines(child.stdout.take().unwrap()),
            child,
            next_id: 0,
        };
        provider.request(
            "hello",
            json!({
                "protocol": {"min": 1, "max": 1},
                "peer": {"name": "live-test", "version": "0.1.0"},
            }),
        );
        provider
    }

    fn attached_to(target: &Target) -> Self {
        let mut provider = Self::start();
        provider.attach(target);
        provider
    }

    fn attach(&mut self, target: &Target) {
        self.request(
            "debug.attach",
            json!({"target": {"kind": "pid", "pid": target.child.id()}}),
        );
        target.assert_frozen();
    }

    fn receive(&mut self) -> Value {
        let line = self.lines.recv_timeout(TIMEOUT).unwrap_or_else(|error| {
            std::thread::sleep(SILENCE); // Let a dying process finish.
            panic!(
                "the provider sent nothing ({error}); exit status {:?}",
                self.child.try_wait().unwrap()
            )
        });
        serde_json::from_str(&line).unwrap()
    }

    /// Send a request and return the whole response.
    fn send(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"version": 1, "id": id, "method": method, "params": params});
        writeln!(self.stdin.as_mut().unwrap(), "{request}").unwrap();
        let response = self.receive();
        assert_eq!(response["id"], id, "{method}: {response}");
        response
    }

    /// Send a request that must succeed and return its result.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let response = self.send(method, params);
        assert!(response["error"].is_null(), "{method}: {response}");
        response["result"].clone()
    }

    fn close_stdin(&mut self) {
        self.stdin = None;
    }

    fn wait_for_exit(&mut self) {
        let deadline = Instant::now() + TIMEOUT;
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the provider did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn detach_releases_the_target_while_the_provider_lives() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    assert_eq!(provider.request("debug.detach", json!({})), json!({}));
    target.assert_released();
    assert_eq!(provider.child.try_wait().unwrap(), None);
}

#[test]
fn a_detached_target_can_be_attached_again() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.request("debug.detach", json!({}));
    target.assert_released();
    provider.attach(&target);
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn detach_at_a_breakpoint_leaves_a_target_that_still_runs() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.request(
        "debug.breakpoint.set",
        json!({"address": target.beat_at, "kind": "software"}),
    );
    provider.request("debug.continue", json!({}));
    let stopped = provider.receive();
    assert_eq!(stopped["method"], "debug.stopped", "{stopped}");
    assert_eq!(stopped["params"]["pc"], json!(target.beat_at), "{stopped}");
    target.assert_frozen();
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn shutdown_releases_the_target() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    assert_eq!(provider.request("$/shutdown", json!({})), json!({}));
    provider.wait_for_exit();
    target.assert_released();
}

#[test]
fn closing_stdin_releases_the_target() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.close_stdin();
    provider.wait_for_exit();
    target.assert_released();
}

#[test]
fn a_target_that_never_stops_is_a_timeout_and_can_be_detached() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let response = provider.send("debug.continue", json!({}));
    assert_eq!(response["error"]["code"], "timeout", "{response}");
    let response = provider.send("debug.contexts.list", json!({}));
    assert_eq!(response["error"]["code"], "bad_state", "{response}");
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn a_failed_attach_does_not_spoil_the_next_one() {
    let mut target = Target::start();
    let mut provider = Provider::start();
    // Process ids are multiples of four, so this one never exists.
    let missing = json!({"target": {"kind": "pid", "pid": 0x7fff_fff1}});
    let response = provider.send("debug.attach", missing);
    assert_eq!(response["error"]["code"], "target", "{response}");
    provider.attach(&target);
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn the_provider_survives_removing_a_breakpoint() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let breakpoint = provider.request(
        "debug.breakpoint.set",
        json!({"address": target.beat_at, "kind": "software"}),
    );
    provider.request("debug.breakpoint.remove", breakpoint);
    assert_eq!(
        provider.request("debug.breakpoint.list", json!({})),
        json!([])
    );
    provider.request("debug.detach", json!({}));
    target.assert_released();
}
