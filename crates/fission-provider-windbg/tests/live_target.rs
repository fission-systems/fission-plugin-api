//! How the provider runs, stops and lets go of a live process, checked through
//! the real binary and DbgEng. The debuggee is this test binary, started again.
#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Debug::IsDebuggerPresent;

const TARGET_ENV: &str = "FISSION_WINDBG_LIVE_TARGET";
/// Longer than the provider's own 30 s wait for an attach or a step.
const TIMEOUT: Duration = Duration::from_secs(45);
/// What counts as answering at once on a busy machine.
const AT_ONCE: Duration = Duration::from_secs(5);
/// The target beats every 20 ms, so this much silence means it is frozen.
const SILENCE: Duration = Duration::from_millis(500);

const EXIT_CODE: i32 = 7;
const ACCESS_VIOLATION: u32 = 0xc000_0005;

static LAST_BEAT: AtomicU64 = AtomicU64::new(0);
static FILLED: AtomicU8 = AtomicU8::new(0);

#[inline(never)]
extern "C" fn beat(number: u64) {
    LAST_BEAT.store(number, Ordering::SeqCst);
    // SAFETY: IsDebuggerPresent takes no arguments and only reads the PEB.
    let debugged = unsafe { IsDebuggerPresent() }.as_bool();
    println!("beat {number} {debugged}");
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn LdrLockLoaderLock(flags: u32, disposition: *mut u32, cookie: *mut usize) -> i32;
}

/// Hold the lock that new threads normally take as they start, as a process
/// that hangs in `DllMain` does.
fn hold_the_loader_lock() -> ! {
    let mut cookie = 0;
    // SAFETY: Without flags the call blocks until it owns the lock, does not
    // use `disposition`, and writes only `cookie`.
    let status = unsafe { LdrLockLoaderLock(0, std::ptr::null_mut(), &mut cookie) };
    println!("loader lock {status:#x}");
    loop {
        std::thread::park();
    }
}

/// Set every bit of `ymm6` and spin, so that the registers stay that way.
fn fill_a_vector_register() -> ! {
    assert!(std::arch::is_x86_feature_detected!("avx2"));
    // SAFETY: AVX2 is there. The block never returns, so it may use any
    // register, and it writes only `FILLED`.
    unsafe {
        std::arch::asm!(
            "vpcmpeqd ymm6, ymm6, ymm6",
            "mov byte ptr [{filled}], 1",
            "2:",
            "pause",
            "jmp 2b",
            filled = in(reg) FILLED.as_ptr(),
            options(noreturn),
        )
    }
}

/// Runs only when the target is told to `exit`.
#[inline(never)]
extern "C" fn leave(code: i32) {
    std::process::exit(code);
}

/// The debuggee, not a test: `Target::start` runs it in a new process.
#[test]
#[ignore = "helper process for the other tests"]
fn target_process() {
    if std::env::var_os(TARGET_ENV).is_none() {
        return;
    }
    std::thread::spawn(|| match std::io::stdin().lines().next() {
        Some(Ok(order)) if order == "exit" => leave(EXIT_CODE),
        Some(Ok(order)) if order == "hang" => hold_the_loader_lock(),
        Some(Ok(order)) if order == "fill" => fill_a_vector_register(),
        // SAFETY: Not safe at all: address 8 is never mapped, and the access
        // violation is the point.
        Some(Ok(order)) if order == "crash" => unsafe {
            std::ptr::without_provenance_mut::<u64>(8).write_volatile(1);
        },
        _ => {}
    });
    println!(
        "addresses {:#x} {:#x} {:#x}",
        beat as extern "C" fn(u64) as usize,
        LAST_BEAT.as_ptr() as usize,
        leave as extern "C" fn(i32) as usize,
    );
    // Bounded, so a target that outlives a crashed test still exits.
    for number in 0..6000 {
        beat(number);
        if FILLED.swap(0, Ordering::SeqCst) != 0 {
            println!("filled");
        }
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
    last_beat_at: String,
    leave_at: String,
}

impl Target {
    fn start() -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "target_process", "--ignored", "--nocapture"])
            .env(TARGET_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = lines(child.stdout.take().unwrap());
        let addresses: Vec<String> = loop {
            let line = lines.recv_timeout(TIMEOUT).expect("the target starts");
            if let Some((_, addresses)) = line.split_once("addresses ") {
                break addresses.split(' ').map(str::to_string).collect();
            }
        };
        let [beat_at, last_beat_at, leave_at] = addresses.try_into().unwrap();
        Self {
            child,
            lines,
            beat_at,
            last_beat_at,
            leave_at,
        }
    }

    /// Tell the target to `exit`, `crash`, `hang` or `fill` as soon as it runs.
    fn order(&mut self, order: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{order}").unwrap();
    }

    fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < deadline, "the target did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn next_line(&self) -> String {
        self.lines.recv_timeout(TIMEOUT).expect("the target runs")
    }

    fn assert_running(&self) {
        for _ in 0..5 {
            self.next_line();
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

    /// Send a request without reading anything, and return its id.
    fn write(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({"version": 1, "id": id, "method": method, "params": params});
        writeln!(self.stdin.as_mut().unwrap(), "{request}").unwrap();
        id
    }

    /// Send a request and return the whole response.
    fn send(&mut self, method: &str, params: Value) -> Value {
        let id = self.write(method, params);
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

    /// Send a request that must fail, and return the error code.
    fn refused(&mut self, method: &str, params: Value) -> String {
        let response = self.send(method, params);
        let code = response["error"]["code"].as_str();
        code.unwrap_or_else(|| panic!("{method} was accepted: {response}"))
            .to_string()
    }

    /// Let the target run, which must not wait for it to stop.
    fn resume(&mut self) {
        let asked = Instant::now();
        assert_eq!(self.request("debug.continue", json!({})), json!({}));
        let waited = asked.elapsed();
        assert!(waited < AT_ONCE, "debug.continue took {waited:?}");
    }

    /// The `Stop` in the next frame, which must be a `debug.stopped`, and the
    /// only one.
    fn stopped(&mut self) -> Value {
        let frame = self.receive();
        assert_eq!(frame["method"], "debug.stopped", "{frame}");
        assert!(frame.get("id").is_none(), "{frame}");
        if let Ok(extra) = self.lines.recv_timeout(SILENCE) {
            panic!("one stop was reported twice: {frame} then {extra}");
        }
        frame["params"].clone()
    }

    fn set_breakpoint(&mut self, params: Value) -> Value {
        self.request("debug.breakpoint.set", params)["id"].clone()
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
    provider.resume();
    assert_eq!(provider.stopped()["pc"], json!(target.beat_at));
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
fn closing_stdin_releases_a_running_target() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.resume();
    target.assert_running();
    provider.close_stdin();
    provider.wait_for_exit();
    target.assert_released();
}

#[test]
fn a_running_target_can_be_detached() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.resume();
    target.assert_running();
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn detaching_a_running_target_removes_its_breakpoints() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.set_breakpoint(json!({"address": target.leave_at, "kind": "software"}));
    provider.resume();
    target.assert_running();
    provider.request("debug.detach", json!({}));
    // A breakpoint left behind would kill the target with 0x80000003.
    target.order("exit");
    assert_eq!(target.exit_code(), Some(EXIT_CODE));
}

#[test]
fn interrupt_stops_a_running_target() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    for _ in 0..2 {
        provider.resume();
        target.assert_running();
        let response = provider.send("debug.contexts.list", json!({}));
        assert_eq!(response["error"]["code"], "bad_state", "{response}");
        assert_eq!(provider.request("debug.interrupt", json!({})), json!({}));
        let stop = provider.stopped();
        assert_eq!(stop["reason"], "interrupt", "{stop}");
        target.assert_frozen();
    }
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn interrupt_right_after_continue_stops_the_target() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    for _ in 0..20 {
        provider.resume();
        provider.request("debug.interrupt", json!({}));
        assert_eq!(provider.stopped()["reason"], "interrupt");
    }
    target.assert_frozen();
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn interrupt_stops_a_target_that_hangs_in_the_loader() {
    let mut target = Target::start();
    target.order("hang");
    while !target.next_line().contains("loader lock 0x0") {}
    let mut provider = Provider::attached_to(&target);
    provider.resume();
    target.assert_running();
    provider.request("debug.interrupt", json!({}));
    let stop = provider.stopped();
    assert_eq!(stop["reason"], "interrupt", "{stop}");
    target.assert_frozen();
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn detach_right_after_interrupt_leaves_a_target_that_still_runs() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.resume();
    target.assert_running();
    provider.request("debug.interrupt", json!({}));
    // The stop may or may not beat the detach, so do not expect a next frame.
    let id = provider.write("debug.detach", json!({}));
    let mut frame = provider.receive();
    if frame["method"] == "debug.stopped" {
        frame = provider.receive();
    }
    assert_eq!(frame, json!({"version": 1, "id": id, "result": {}}));
    target.assert_released();
}

#[test]
fn an_interrupt_that_races_a_breakpoint_gives_one_stop() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let id = provider.set_breakpoint(json!({"address": target.beat_at, "kind": "software"}));
    for round in 0..20 {
        provider.resume();
        // The target beats every 20 ms: ask before, around and after a beat.
        std::thread::sleep(Duration::from_millis(round * 2));
        let asked = provider.write("debug.interrupt", json!({}));
        let first = provider.receive();
        let (response, stop) = if first["method"] == "debug.stopped" {
            (provider.receive(), first)
        } else {
            (first, provider.receive())
        };
        assert_eq!(response["id"], asked, "{response}");
        assert_eq!(stop["method"], "debug.stopped", "{stop}");
        let stop = &stop["params"];
        match stop["reason"].as_str() {
            Some("breakpoint") => assert_eq!(stop["breakpoint"], id, "{stop}"),
            reason => assert_eq!(reason, Some("interrupt"), "{stop}"),
        }
    }
    provider.request("debug.detach", json!({}));
    target.assert_released();
}

#[test]
fn every_continue_reports_the_breakpoint_it_stopped_at() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let id = provider.set_breakpoint(json!({"address": target.beat_at, "kind": "software"}));
    for _ in 0..3 {
        provider.resume();
        let stop = provider.stopped();
        assert_eq!(stop["reason"], "breakpoint", "{stop}");
        assert_eq!(stop["breakpoint"], id, "{stop}");
        assert_eq!(stop["pc"], json!(target.beat_at), "{stop}");
    }
}

#[test]
fn a_data_breakpoint_is_a_watchpoint() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let id = provider.set_breakpoint(json!({
        "address": target.last_beat_at, "kind": "watch", "access": "w", "size": 8,
    }));
    provider.resume();
    let stop = provider.stopped();
    assert_eq!(stop["reason"], "watchpoint", "{stop}");
    assert_eq!(stop["breakpoint"], id, "{stop}");
}

#[test]
fn a_step_is_not_a_breakpoint() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.set_breakpoint(json!({"address": target.beat_at, "kind": "software"}));
    provider.resume();
    let context = provider.stopped()["context"].clone();
    let stop = provider.request("debug.step", json!({"context": context}));
    assert_eq!(stop["reason"], "step", "{stop}");
    assert_eq!(stop["context"], context, "{stop}");
    assert_ne!(stop["pc"], json!(target.beat_at), "{stop}");
    assert!(stop.get("breakpoint").is_none(), "{stop}");
}

#[test]
fn a_crash_is_an_exception() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    target.order("crash");
    provider.resume();
    let stop = provider.stopped();
    assert_eq!(stop["reason"], "exception", "{stop}");
    assert_eq!(stop["exception"], ACCESS_VIOLATION, "{stop}");
}

#[test]
fn an_exit_is_reported_and_leaves_the_provider_ready_for_another_target() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    target.order("exit");
    provider.resume();
    let stop = provider.stopped();
    assert_eq!(stop["reason"], "exited", "{stop}");
    assert_eq!(stop["exit_code"], EXIT_CODE, "{stop}");
    let response = provider.send("debug.modules.list", json!({}));
    assert_eq!(response["error"]["code"], "bad_state", "{response}");
    assert_eq!(target.exit_code(), Some(EXIT_CODE));

    let mut next = Target::start();
    provider.attach(&next);
    provider.request("debug.detach", json!({}));
    next.assert_released();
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

#[test]
fn a_hardware_breakpoint_stops_the_target() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let id = provider.set_breakpoint(json!({"address": target.beat_at, "kind": "hardware"}));
    let list = provider.request("debug.breakpoint.list", json!({}));
    assert_eq!(list[0]["kind"], "hardware", "{list}");
    for round in 0..3 {
        provider.resume();
        let stop = provider.stopped();
        assert_eq!(stop["reason"], "breakpoint", "{stop}");
        assert_eq!(stop["breakpoint"], id, "{stop}");
        assert_eq!(stop["pc"], json!(target.beat_at), "{stop}");
        // The stop is before `beat` runs, so a later one proves it ran.
        if round > 0 {
            target.next_line();
        }
    }
}

#[test]
fn detach_removes_hardware_breakpoints() {
    let mut target = Target::start();
    let mut provider = Provider::attached_to(&target);
    provider.set_breakpoint(json!({"address": target.leave_at, "kind": "hardware"}));
    provider.resume();
    target.assert_running();
    provider.request("debug.detach", json!({}));
    // A debug register left armed would kill the target with 0x80000004.
    target.order("exit");
    assert_eq!(target.exit_code(), Some(EXIT_CODE));
}

#[test]
fn a_breakpoint_parameter_that_cannot_be_honoured_is_refused() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    for (params, code) in [
        (
            json!({"kind": "software", "space": "physical"}),
            "unsupported",
        ),
        (json!({"kind": "watch", "space": "physical"}), "unsupported"),
        (json!({"kind": "software", "size": 1}), "invalid_params"),
        (json!({"kind": "hardware", "size": 4}), "invalid_params"),
    ] {
        let mut params = params;
        params["address"] = json!(target.beat_at);
        assert_eq!(
            provider.refused("debug.breakpoint.set", params.clone()),
            code,
            "{params}"
        );
    }
    assert_eq!(
        provider.request("debug.breakpoint.list", json!({})),
        json!([])
    );
    provider.set_breakpoint(json!({
        "address": target.beat_at, "kind": "hardware", "size": 1, "space": "virtual",
    }));
}

#[test]
fn continuing_a_single_context_is_unsupported() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let context = provider.request("debug.contexts.list", json!({}))[0]["id"].clone();
    // The engine resumes every thread, so `{}` would claim more than it does.
    let code = provider.refused("debug.continue", json!({"context": context}));
    assert_eq!(code, "unsupported");
    target.assert_frozen();
    provider.resume();
    target.assert_running();
}

#[test]
fn a_context_that_does_not_exist_is_not_found() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let context = provider.request("debug.contexts.list", json!({}))[0]["id"]
        .as_u64()
        .unwrap();
    let address = &target.last_beat_at;
    let read = json!({"address": address, "size": 8, "context": context});
    provider.request("debug.memory.read", read);
    // The second one names a real thread once it is cut to 32 bits.
    for missing in [9999, context + (1 << 32)] {
        for (method, params) in [
            (
                "debug.memory.read",
                json!({"address": address, "size": 8, "context": missing}),
            ),
            (
                "debug.memory.write",
                json!({"address": address, "bytes": "00", "context": missing}),
            ),
            ("debug.registers.read", json!({"context": missing})),
            (
                "debug.registers.write",
                json!({"context": missing, "name": "rax", "value": "0x1"}),
            ),
            ("debug.step", json!({"context": missing})),
        ] {
            assert_eq!(provider.refused(method, params), "not_found", "{method}");
        }
    }
    target.assert_frozen();
}

/// Read `names` from the first thread, as `(bits, value)`.
fn registers(provider: &mut Provider, names: &[&str]) -> Vec<(u64, String)> {
    let params = json!({"context": first_context(provider), "names": names});
    let result = provider.request("debug.registers.read", params);
    result
        .as_array()
        .unwrap()
        .iter()
        .map(|register| {
            (
                register["bits"].as_u64().unwrap(),
                register["value"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn first_context(provider: &mut Provider) -> u64 {
    provider.request("debug.contexts.list", json!({}))[0]["id"]
        .as_u64()
        .unwrap()
}

#[test]
fn registers_are_read_at_their_own_width() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let names = [
        "rax", "eax", "ax", "al", "ah", "zf", "iopl", "cs", "efl", "mm0", "st0", "xmm0", "ymm0l",
        "ymm0h",
    ];
    let widths: Vec<u64> = registers(&mut provider, &names)
        .into_iter()
        .map(|(bits, _)| bits)
        .collect();
    assert_eq!(
        widths,
        [64, 32, 16, 8, 8, 1, 2, 16, 32, 64, 80, 128, 128, 128]
    );
}

#[test]
fn a_wide_register_round_trips_whole() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let context = first_context(&mut provider);
    for (name, value) in [
        ("xmm0", "0x112233445566778899aabbccddeeff01"),
        // 1.0 in the 80-bit format of the x87.
        ("st1", "0x3fff8000000000000000"),
        ("mm3", "0x1122334455667788"),
        ("eax", "0xfedcba98"),
        ("cs", "0x33"),
    ] {
        let write = json!({"context": context, "name": name, "value": value});
        provider.request("debug.registers.write", write);
        assert_eq!(registers(&mut provider, &[name])[0].1, value, "{name}");
    }
}

#[test]
fn a_register_value_that_does_not_fit_is_refused() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let context = first_context(&mut provider);
    let before = registers(&mut provider, &["cs", "rax"]);
    for (name, value) in [
        ("cs", "0x10033"),
        ("eax", "0x100000000"),
        ("al", "0x100"),
        ("zf", "0x2"),
        ("rax", "0x10000000000000000"),
    ] {
        let write = json!({"context": context, "name": name, "value": value});
        let code = provider.refused("debug.registers.write", write);
        assert_eq!(code, "invalid_params", "{name}");
    }
    assert_eq!(registers(&mut provider, &["cs", "rax"]), before);
}

#[test]
fn a_register_the_engine_cannot_carry_whole_is_unsupported() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let context = first_context(&mut provider);
    for name in ["ymm0", "YMM1", "zmm0", "zmm0h"] {
        let read = json!({"context": context, "names": [name]});
        let code = provider.refused("debug.registers.read", read);
        assert_eq!(code, "unsupported", "{name}");
        let write = json!({"context": context, "name": name, "value": "0x1"});
        let code = provider.refused("debug.registers.write", write);
        assert_eq!(code, "unsupported", "{name}");
    }
}

#[test]
fn a_fifth_debug_register_breakpoint_is_refused() {
    let target = Target::start();
    let mut provider = Provider::attached_to(&target);
    let next_to_leave = u64::from_str_radix(&target.leave_at[2..], 16).unwrap() + 1;
    // Three that are never hit, and one that is.
    for params in [
        json!({"address": target.leave_at, "kind": "hardware"}),
        json!({"address": format!("{next_to_leave:#x}"), "kind": "hardware"}),
        json!({"address": target.leave_at, "kind": "watch", "access": "w"}),
    ] {
        provider.set_breakpoint(params);
    }
    let last = provider.set_breakpoint(json!({"address": target.beat_at, "kind": "hardware"}));
    let fifth = json!({"address": target.last_beat_at, "kind": "watch", "access": "w", "size": 8});
    let code = provider.refused("debug.breakpoint.set", fifth.clone());
    assert_eq!(code, "resource_exhausted");
    // Breakpoint instructions need no debug register.
    let software = provider.set_breakpoint(json!({"address": target.leave_at, "kind": "software"}));
    provider.request("debug.breakpoint.remove", json!({"id": software}));
    provider.resume();
    assert_eq!(provider.stopped()["breakpoint"], last);
    provider.request("debug.breakpoint.remove", json!({"id": last}));
    provider.set_breakpoint(fifth);
    provider.resume();
    assert_eq!(provider.stopped()["reason"], "watchpoint");
}

#[test]
fn the_halves_of_a_vector_register_hold_its_value() {
    let mut target = Target::start();
    target.order("fill");
    while target.next_line() != "filled" {}
    let mut provider = Provider::attached_to(&target);
    let ones = json!(format!("0x{}", "f".repeat(32)));
    let contexts = provider.request("debug.contexts.list", json!({}));
    let filled = contexts.as_array().unwrap().iter().any(|context| {
        let read = json!({"context": context["id"], "names": ["ymm6l", "ymm6h"]});
        let halves = provider.request("debug.registers.read", read);
        halves[0]["value"] == ones && halves[1]["value"] == ones
    });
    assert!(filled, "no thread has all of `ymm6` set in {contexts}");
}
