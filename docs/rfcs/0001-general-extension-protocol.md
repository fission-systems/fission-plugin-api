# RFC 0001: one protocol for consumers and providers

- **Status:** Accepted, 2026-12-08. The owner accepted Q1–Q12 as recommended (section 12).
  Amended 2026-12-25 for Fission ADR 0041 (sections 6.2 and 7.1), and
  2026-12-26 for the `debug/1` deadlines (sections 6.1, 6.2 and 6.4).
- **Date:** 2026-12-08
- **Scope:** this repository (protocol v1, the SDKs, the reference host, two
  standard namespaces). The Fission-side hooks in section 8 are a sketch only;
  they land later, as their own PRs in the Fission repository.
- **Changes:** [PROTOCOL.md](../PROTOCOL.md) gains a v1 section; v0 is
  unchanged. [ARCHITECTURE.md](../ARCHITECTURE.md) ("Integration") and
  [ROADMAP.md](../ROADMAP.md) (M1, M5, M6) are rewritten once this is accepted.

## 1. Summary

Fission is a binary analysis toolkit, and the decompiler is one part of it.
Some parts that people ask for do not belong inside the Fission process.
Kernel debugging needs a transport to a remote target (a gdbstub, Windows
KDNET, a JTAG probe). Proving a claim needs Lean, which is a whole toolchain.
This RFC makes those parts **providers**: separate processes that Fission
starts and calls through a versioned protocol. It uses the same framing and
capability negotiation as today's direction, where scripts (**consumers**)
call Fission.

Protocol v1 is a superset of v0. Here is what it adds:

1. **Two directions, one wire.** The process that spawns its peer speaks
   first and is the *spawner*. The process it starts is the *spawnee*. Any
   v1 peer may send requests, responses and notifications.
2. **Versioned capability namespaces.** Examples are `debug/1` and
   `prove/1`, with additive evolution inside a major version and a vendor
   prefix for experiments.
3. **Lifecycle and trust rules.** These cover spawning, timeouts, frame and
   output caps, cancellation, and honest confinement reporting. They allow no
   in-process code loading and no `unsafe` on the Fission side.
4. **Provenance.** A provider's answer is recorded as coming from that
   provider, and only Fission states what a provider is asked to prove.

## 2. Where things stand (2026-12-08)

| Piece | State | Source |
|---|---|---|
| Protocol v0 (this repo) | Line-delimited JSON on stdio. One direction (client → host). `hello` returns `backend` and a flat `capabilities` list. Read-only static methods. | [PROTOCOL.md](../PROTOCOL.md), `crates/fission-plugin-protocol` |
| v0 version check | The reference host answers any request whose `version` is not 0 with `version_mismatch` (echoing `version: 0`). The Rust SDK and the Python client reject any response whose `version` is not 0. | `fission-plugin-host/src/main.rs` `call`, `fission-plugin-sdk` `Client::call`, `python/fission_plugin_api/__init__.py` |
| Consumer backend | One `fission_cli --contract v1 --no-db CMD BINARY ... --json` process per uncached method. | `fission-plugin-host/src/fission.rs` |
| Fission in-process plugins | `crates/fission-plugin` loads dylibs. 63 source lines in the crate mention `unsafe` (grep on Fission `origin/main` c7011d0ab: `dylib.rs` 34, `plugin/manager/` 21, `worker.rs` 7, `events.rs` 1). It is compiled into `fission-dynamic` (which builds a `PluginManager`), but nothing loads a plugin. It is deleted after the v1.0.0 tag. | Fission repo |
| Fission out-of-process worker | `fission-plugin::worker` already spawns a process and talks to it over bounded stdio JSON. It applies deny-by-default capability grants (`read_analysis`, `edit_project`, `mutate_live_execution`), timeouts, frame caps and an honest `OsConfinementReport`. Its rlimits are set in a `pre_exec` closure, which needs `unsafe`. It goes away with the crate. | `crates/fission-plugin/src/worker.rs`, `security.rs` |
| Debugger | `fission_cli debug` drives one `ExecutionBackend` trait. Its backends are native (Linux ptrace, macOS, Windows Win32) and `--emulator`. `attach` takes a pid, and the trait has no hardware breakpoints, CPU contexts or physical memory (`hw-bp` parses but is refused). `debug session` runs a script of commands against one live machine in one invocation. | `fission-dynamic/src/debug/traits.rs`, `fission-cli/src/cli/oneshot/debug_session.rs` |
| Lean | `fission-dir::formal` already states pure bit-vector obligations as Lean *challenges* and checks untrusted *solutions* with `lake comparator`. It records `statement_digest`, `artifact_digest`, `semantics_version` (`fission-pcode-semantics/0`), the toolchain (`leanprover/lean4:v4.36.0`) and an axiom profile, and it replays proofs through independent kernels (#1349). Nothing outside its tests calls it, and ordinary builds do not need Lean. | `crates/fission-dir/src/formal.rs`, `formal/replay.rs`, `formal/` (Lake project), Fission #1348 |
| CLI contract | `--contract v1` (`fission-cli/1`) becomes frozen at 1.0.0 (not tagged yet; the CLI is 0.7.0). New optional flags and additive JSON fields are minor changes. Removing or changing a flag, field, exit code or error code needs a major. The policy does not say whether a *new* error code is minor (Q12). | Fission `docs/VERSIONING.md` |

So Fission already has a Lean checker and two debugger backends, but both
are wired in process. What Fission lacks is a way to put that code *outside*
its process behind a contract.

## 3. Goals and non-goals

Goals:

- A kernel-debug backend or a prover can be written in any language, shipped
  on its own release cadence, and used by `fission_cli` without a Fission
  rebuild.
- One framing, one handshake and one error vocabulary for both directions,
  so a v0 client keeps working byte for byte.
- Fission takes **no new third-party production dependency** for any of
  this. Heavy dependencies (Lean, a KD transport, an SMT solver) live in the
  provider.
- The Fission side has no `unsafe`, no dylib loading, and no code that runs
  in Fission's address space.
- Every answer a provider gives is labelled with the provider that gave it.
  A provider never decides what is being claimed.

Non-goals (for v1):

- Network transport between peers. v1 is stdio pipes to a child process. A
  provider may open its own sockets, for example to a gdbstub, if it is
  granted that permission (section 6.3).
- Mutating Fission's analysis database (roadmap M4).
- A package registry or automatic installation. No provider is downloaded
  or started unless the user names it.
- GUI or IDE integration. A Debug Adapter Protocol bridge can be a provider
  later (section 11).

## 4. Terms

- **Peer:** either end of a connection.
- **Spawner / spawnee:** the spawner starts the spawnee as a child process
  and owns its lifetime. In the consumer direction, the script's SDK spawns
  the host. In the provider direction, `fission_cli` spawns the provider.
- **Consumer:** a script that calls Fission's analysis (today's direction).
  **Provider:** a process that serves a namespace Fission calls, such as
  `debug` or `prove`.
- **Namespace:** a named, versioned set of methods and notifications, such
  as `debug/1`.
- **Caller / callee:** the sender and the receiver of one request. In v1,
  either peer can be either.

## 5. Protocol v1

### 5.1 Framing (unchanged from v0)

- Each message is one UTF-8 JSON object on one line, ending in `\n`. Logs go
  to stderr.
- Every message carries `"version"`. In a v1 session it is `1`.
- Message kinds (v1 adds the third and lets both peers send the first):

  | Kind | Has `id` | Has `method` | Has `result` or `error` |
  |---|---|---|---|
  | request | yes | yes | no |
  | response | yes | no | exactly one |
  | notification (v1 only) | no | yes | no |

- **Ids.** Each peer numbers its own requests with non-negative integers. A
  response carries the id of the request it answers. A message with `method`
  is never a response, so the two peers' id spaces cannot be confused.
- Every request gets exactly one response, including a cancelled one
  (section 6.6). This is the v0 rule, kept.
- **Ordering.** By default each peer has at most one request in flight
  (`max_in_flight: 1`), which is v0's synchronous behaviour. A peer may
  advertise a larger `max_in_flight` in `hello`. Responses can then arrive
  out of order and are matched by id. Notifications are delivered in the
  order they were sent.
- **Addresses** are canonical lowercase hex strings, as in v0. **Bytes** in
  every new namespace are lowercase hex strings (`"48 89 e5"` is not
  accepted; `"4889e5"` is). v0's `memory.read` keeps its JSON number array.
- A malformed line ends the session. The peer that read it closes its side
  and reports `transport`.

### 5.2 Version selection and v0 compatibility

The first request on a connection fixes the session's version.

- **First request has `version: 0`.** The session is v0 for its whole life.
  `hello` is optional and returns the v0 shape (`backend`, `capabilities`).
  Every response carries `version: 0`. The callee sends no notifications
  and no requests. A v1 host must behave exactly like a v0 host here,
  because v0 SDKs reject any other `version` value.
- **First request has `version: 1`.** It must be `hello`. Any other method
  gets `invalid_params` and the connection is closed. The `hello` result
  selects the protocol version (section 5.3).
- A peer that only speaks v0 answers a v1 `hello` with `version_mismatch`.
  The reference host does this today. A v1 spawner that wants to talk to a
  v0 peer then reconnects (restarts the child) and sends a v0 `hello`. A
  spawner never mixes versions on one connection.

| Spawner | Spawnee | Outcome |
|---|---|---|
| v0 SDK | v0 host | Today's behaviour. |
| v0 SDK | v1 host | v0 session. The v1 host serves the v0 methods with the v0 shapes. |
| v1 SDK | v0 host | The v1 `hello` gets `version_mismatch`. The SDK restarts the child and continues as v0, with only the v0 methods. |
| v1 SDK | v1 host | v1 session. Namespaces are negotiated. |
| `fission_cli` | provider | Always v1. A provider that answers `version_mismatch` is refused. |

### 5.3 `hello` (v1)

The spawner always sends `hello` first. The spawnee answers with what it
serves.

```json
{"version":1,"id":0,"method":"hello","params":{
  "protocol":{"min":1,"max":1},
  "peer":{"name":"fission_cli","version":"1.0.0"},
  "wants":[{"namespace":"debug","versions":[1]}],
  "offers":[],
  "limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}
```

```json
{"version":1,"id":0,"result":{
  "protocol":1,
  "peer":{"name":"kd-gdbstub","version":"0.1.0"},
  "namespaces":[{"name":"debug","version":1,
    "methods":["debug.attach","debug.detach","debug.contexts.list","debug.registers.read",
               "debug.registers.write","debug.memory.read","debug.memory.write",
               "debug.breakpoint.set","debug.breakpoint.remove","debug.breakpoint.list",
               "debug.step","debug.continue","debug.interrupt","debug.modules.list"],
    "notifications":["debug.stopped"],
    "features":{"spaces":["virtual","physical"],"breakpoint_kinds":["software","hardware"],"max_read":65536}}],
  "capabilities":["debug.attach","debug.detach","..."],
  "limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}
```

- `protocol` is the range of v1-or-later versions the spawner accepts, so
  `min` is at least 1. The spawnee answers with one version in that range,
  or with `version_mismatch`. A v0 session is never negotiated inside a v1
  `hello`; it is reached by reconnecting (section 5.2).
- `wants` is advisory. The spawnee lists everything it serves, and the
  spawner refuses the session if a namespace it needs is missing.
- `offers` lists namespaces the *spawner* serves back to the spawnee, for
  callbacks (section 7.3). It is empty unless the spawner chose to grant
  callbacks.
- `capabilities` repeats every method name as a flat list, as v0 did, so a
  simple client can still test `"debug.step" in capabilities`.
- Each side's `limits` are the most it will *accept*. The effective frame
  cap in each direction is the receiver's value.

### 5.4 Namespaces and their versions

- **Name.** A namespace name is a lowercase identifier. Methods are
  `<namespace>.<name>`, possibly dotted (`debug.breakpoint.set`).
  Notifications follow the same rule (`debug.stopped`).
- **Version.** Each namespace has one integer major version, advertised in
  `hello`. Within a major version, changes are additive only:
  - a new method, advertised in `methods`;
  - a new optional parameter, which a caller may send only if the callee
    advertises it through `features`;
  - a new result field;
  - a new `features` key.

  Removing anything, renaming it, or changing its meaning needs a new major
  version (`debug/2`). A spawnee may serve two majors side by side. In that
  case `hello`'s `namespaces` lists both, and the method names of the newer
  one carry a suffix, `debug2.step`. (This is open question Q8; the
  alternative is a per-session version switch.)
- **Tolerance rules.**
  - A *caller* must ignore unknown fields in a result.
  - A *callee* must reject unknown parameters with `invalid_params`. A
    silently ignored parameter is how a `debug.memory.write` with a new
    `verify: true` flag would quietly not verify.
- **Who may name what.**

  | Prefix | Owner | Rule |
  |---|---|---|
  | `$` | protocol | `$/cancel`, `$/progress`, `$/log`, `$/shutdown` (section 5.5) |
  | v0 method names (`functions.list`, `memory.read`, `binary.info`, `sections.list`, `imports.list`, `exports.list`, `strings.list`, `disasm.*`, `decompile.function`, `xrefs.*`) | this repo | Grouped as namespace `analysis/1`. They keep their v0 names and their v0 meaning. |
  | `debug`, `prove` | this repo | Defined by this RFC (section 7). |
  | any other unprefixed name | this repo | Reserved. A new standard namespace needs an RFC here. |
  | `x-<vendor>.` | vendor | For experiments and private extensions (`x-acme.kdnet.*`). Never claimed by Fission. Promotion to a standard name goes through an RFC. |

- **Schemas.** Each standard namespace gets a document
  (`docs/namespaces/<name>.md`), JSON Schemas
  (`schemas/<name>/<major>/*.schema.json`) and a set of conformance
  transcripts (section 10). Typed Rust structs live in
  `fission-plugin-protocol`, which keeps `serde` and `serde_json` as its only
  dependencies.

### 5.5 Protocol methods

| Message | Kind | Meaning |
|---|---|---|
| `$/cancel {id}` | notification | Asks the callee to stop request `id`. Best effort. The request is still answered once: with its result if it finished, otherwise with `cancelled`. |
| `$/progress {token, message, done?, total?}` | notification | Progress for a request that passed `progress_token` in its params. Purely informational. |
| `$/log {level, message}` | notification | Structured diagnostics. stderr also stays available and is captured (section 6.5). |
| `$/shutdown {}` | request | The spawnee finishes or cancels outstanding work, releases external state (detaches debug targets), answers `{}`, and exits when stdin closes. |

### 5.6 Errors

v1 keeps every v0 code (`version_mismatch`, `invalid_params`, `unmapped`,
`not_found`, `analysis_failed`, `timeout`, `unsupported`, `backend`,
`transport`). It adds these:

| Code | Meaning |
|---|---|
| `cancelled` | The request was cancelled before it finished. |
| `permission_denied` | The callee needs a permission it was not granted (section 6.3). |
| `resource_exhausted` | A frame, output, memory or rate cap was hit. |
| `bad_state` | The method is not valid in the current state. Examples: `debug.step` while the target runs, or `debug.memory.read` before `debug.attach`. |
| `target` | The remote side the provider fronts failed: the gdbstub disconnected, or the Lean toolchain is missing. `message` says which. |

`error` may carry a `data` object with structured detail. Callers must
tolerate unknown error codes and treat them as `backend`.

## 6. Lifecycle and trust

### 6.1 Provider manifest

A provider is installed by placing a manifest in the providers directory
that Fission resolves through `PathConfig` (for example
`<config>/fission/providers/<id>.json`). The manifest is JSON, because
Fission already depends on `serde_json`.

```json
{
  "id": "kd-gdbstub",
  "version": "0.1.0",
  "protocol": [1],
  "exec": {"path": "/opt/fission-providers/kd-gdbstub/bin/kd-gdbstub", "args": ["--stdio"]},
  "sha256": "9b0c6f...e1",
  "namespaces": [{"name": "debug", "version": 1}],
  "permissions": {
    "network": [{"connect": "127.0.0.1:1234"}],
    "threads": true,
    "filesystem": {"read": [], "write": ["$PROVIDER_CACHE"]},
    "env": ["RUST_LOG"]
  },
  "limits": {"request_timeout_ms": 40000, "max_frame_bytes": 1048576}
}
```

- `sha256` is optional. When it is present, Fission refuses to start an
  executable whose digest differs. Its absence is recorded in the provenance
  (`"pinned": false`).
- `namespaces` must match what `hello` returns. If it does not, the session
  is refused.
- The manifest declares `permissions`, and the policy grants them
  (section 6.3).

### 6.2 Discovery and start

- **Explicit only.** A provider starts only because a flag named it, either
  `--provider <id>` or `--provider <path/to/manifest.json>`. Fission does
  not scan `PATH`, does not start providers implicitly, and downloads
  nothing.
- **Spawn.** `std::process::Command` with stdin and stdout piped and stderr
  captured.
  - The environment is cleared except for the manifest's `env` allowlist,
    plus `PROVIDER_CACHE` and `PROVIDER_SCRATCH`.
  - The working directory is a fresh per-session scratch directory.
  - Rust's standard library opens its own descriptors close-on-exec. A
    descriptor some other code leaked is not closed, and the confinement
    report says so.
- **Handshake.** `hello` must be answered within `handshake_timeout_ms`
  (default 5 s), or the child is killed and the call fails with `target`.
- **End.** Fission sends `$/shutdown`, closes the provider's stdin, waits
  `shutdown_grace_ms` (default 2 s), then kills the process. Fission's
  Ctrl-C path does the same, after sending `$/cancel` for every outstanding
  request.
- **Release a target first.** The grace is too short to wait for a running
  target to stop, and killing a debugger can end its target. So a host
  releases a `debug/1` target with `debug.detach` or `debug.terminate`, under
  the request deadline, before it sends `$/shutdown`.

#### Built-in provider

Added by the 2026-12-25 amendment. A host may run part of itself as a
provider, to put native code behind the process boundary. Such a *built-in
provider* is the host's own executable, so the rules above differ for it:

- **No flag and no discovery.** The host starts itself. A third-party
  provider still starts only when a flag names it.
- **The host's process context.** It inherits the environment, the working
  directory and stdio, so that a program it launches gets what it would get
  from the host. It writes nothing to stdout.
- **Connect-back transport.** Because stdio is taken, the host opens a
  one-connection endpoint and the child connects to it: a Unix domain socket
  in a new directory with mode 0700, or on Windows a loopback TCP port with a
  single-use token. The token is in neither the argument list nor the
  target's environment. The frames are those of section 5.1.
- **Same version.** The host refuses a built-in provider whose `peer.version`
  is not its own.
- **Never abandons a target.** On `$/shutdown` or end of connection it
  releases the target as the host would, before it exits. The host does not
  kill it on a request timeout, because killing a debugger can take its
  target with it.
- **No provenance record.** Its answers are the host's own, so section 6.7
  does not apply.

### 6.3 Permissions and confinement

The process boundary contains crashes. It is not a security sandbox. A
provider is trusted code, running with the permissions it was granted. The
rules below limit damage and say honestly what was enforced.

- **Fission-side code is `#![forbid(unsafe_code)]`.** That rules out the
  `pre_exec` + `setrlimit` approach `fission-plugin::worker` uses today.
  Enforcement is therefore delegated to an external launcher that the
  policy names, and that launcher wraps the provider's command line. On
  Linux it is `bwrap` (comparator, which Fission's formal module runs,
  already sandboxes its builds with it) or `prlimit`. On macOS it is `sandbox-exec` with a generated
  profile. This is open question Q2.
- **The confinement report records what was actually enforced.** Each
  permission is marked `enforced`, `declared_only` (granted, but the OS
  layer cannot restrict it, such as per-host network rules on macOS), or
  `unconfined` (no launcher available, for example on Windows today). The
  report goes into the provenance of every result (section 6.7). This
  carries over the honest-reporting rule of `OsConfinementReport`.
- **Defaults when the manifest declares nothing:**
  - no network;
  - no writes outside the scratch and cache directories;
  - threads allowed (Lean and most runtimes need them; `worker.rs`'s
    `max_processes: 0` would forbid them);
  - no child processes, unless the provider declares `"processes": true`.
    A Lean provider must declare it, because `lake` runs the compiler and
    kernels as children.

### 6.4 Timeouts

- **Per request.** The deadline is `timeout_ms` from the request params when
  the namespace allows it, otherwise the manifest's `request_timeout_ms`,
  otherwise the default below, capped by Fission's policy ceiling. On expiry
  the caller sends `$/cancel`, waits `cancel_grace_ms` (default 1 s) for the
  `cancelled` response, then kills the process. Killing ends the session:
  every outstanding request fails with `timeout`, and later calls fail with
  `transport`.
- **Defaults.** 40 s for a `debug/1` request, 10 s for any other.
  `debug/1` is longer because `attach`, `step` and `detach` wait for the
  target to stop, and killing a debugger can end its target. A `debug/1`
  callee therefore waits at most 30 s for the target within one request and
  then answers `timeout` itself, which keeps the session. A manifest that
  sets `request_timeout_ms` for a debug provider sets it above that wait.
- **`debug.events.poll`.** Its `timeout_ms` is how long the callee waits for
  an event, not the deadline. The deadline is that wait added to the one the
  other rules give.
- **Long waits are notifications, not long requests.** `debug.continue`
  returns as soon as the target runs, and the stop arrives later as
  `debug.stopped`. `prove.check` takes an explicit `timeout_ms` (minutes are
  normal) and reports `$/progress`.
- **Idle.** A provider session with nothing outstanding for
  `idle_timeout_ms` (default 10 min) is shut down.

### 6.5 Output caps

- Frames above the receiver's `max_frame_bytes` (default 1 MiB, Fission
  ceiling 16 MiB) end the session with `resource_exhausted`. Large data
  moves in chunks the namespace defines (`debug.memory.read` is capped by
  `features.max_read`).
- Per-session totals: bytes received (default 256 MiB) and notifications per
  second (default 1,000; excess notifications are counted and reported, not
  silently dropped).
- stderr goes into a 64 KiB ring buffer. Its tail is attached to `target`,
  `transport` and `timeout` failures.

### 6.6 Cancellation

`$/cancel` is advisory, and the callee always answers the request. A callee
that cannot cancel mid-operation finishes and returns its result. The caller
must accept that. If it no longer wants the result, it can ignore it. A
cancelled `prove.check` is never reported as rejected. A cancelled
`debug.continue` (it already returned) does not stop the target; use
`debug.interrupt`.

### 6.7 Provenance: trusting the answers

Process trust (6.3) and answer trust are separate questions.

- Every value Fission prints from a provider carries
  `provenance: {provider, version, sha256, pinned, confinement}`.
  Provider-derived values are never written into `fission-analysis-db` as
  static facts. Runtime observations from a debug provider are kept apart
  from static analysis, as `fission_cli evidence` keeps traces apart today.
- **Fission states every claim.** For `prove`, Fission builds the
  obligation and its statement digest with its own trusted generator
  (`fission-dir::formal::export_challenge`). The provider receives the
  statement; it never writes it. A result whose echoed `statement_digest`
  differs from the one Fission computed is `stale`, and Fission does not
  count it.
- **Search and check are separate roles.** A proof *search* provider is
  untrusted; it could be an AI agent. Only a *check* verdict can make
  Fission report `proved`, and the policy can require the checker to be a
  different, pinned provider (section 7.2). The checker's identity (its
  toolchain, the kernels it ran, their binary digests) goes into the result.
  This mirrors how `formal/replay.rs` already records kernel digests and
  refuses to vote.

## 7. Standard namespaces (first drafts)

### 7.1 `debug/1`

This covers a live target: a user process, a kernel over a gdbstub or KD
link, or a bare-metal target behind a probe. The shape follows Fission's
`ExecutionBackend` where the trait has an operation. Where it has none
(attaching to a target that is not a pid, CPU contexts, physical memory,
hardware breakpoints), P5 adds trait methods whose default answer is
unsupported, so the native and emulator backends are unchanged. With that,
one adapter on the Fission side makes every existing
`debug` subcommand work against any provider.

| Method | Params | Result |
|---|---|---|
| `debug.attach` | `target`: provider-defined object, `kind` required (`gdb-remote`, `kdnet`, `pid`, ...) | `arch`, `language_id` (a SLEIGH language id, as `fission_cli languages` lists them), `contexts`, `stop` (a `Stop`) |
| `debug.detach` | `{}` | `{}`. Removes the provider's breakpoints and resumes the target unless `features.detach_keeps_stopped`. |
| `debug.contexts.list` | `{}` | `[{id, kind: "thread" \| "cpu", name?}]`. A kernel target lists CPUs; a process lists threads. |
| `debug.registers.read` | `context`, `names?` | `[{name, bits, value}]`. `name` is the register's SLEIGH name for `language_id`, and `value` is a hex string. |
| `debug.registers.write` | `context`, `name`, `value` | `{}` |
| `debug.memory.read` | `address`, `size` (≤ `features.max_read`), `space?` (`virtual` default, `physical` if advertised), `context?` | `{address, bytes}`. The whole range, or `unmapped`. A partial read is allowed only when `features.partial_reads` and the request has `partial: true`. |
| `debug.memory.write` | `address`, `bytes`, `space?`, `context?` | `{}` |
| `debug.breakpoint.set` | `address`, `kind` (`software` \| `hardware` \| `watch`), `access?` (`r` \| `w` \| `rw` for `watch`), `size?`, `space?` | `{id}` |
| `debug.breakpoint.remove` | `id` | `{}` |
| `debug.breakpoint.list` | `{}` | `[{id, address, kind, enabled}]` |
| `debug.step` | `context`, `over?` (if `features.step_over`) | `Stop`. Synchronous: one instruction is short. |
| `debug.continue` | `context?` | `{}` at once. The stop arrives as `debug.stopped`. |
| `debug.interrupt` | `{}` | `{}`. A `debug.stopped` with `reason: "interrupt"` follows. |
| `debug.modules.list` | `{}` | `[{name, base, size, path?}]`: loaded images or kernel modules (optional method). |

Notification `debug.stopped` carries a `Stop`:
`{reason, context, pc, breakpoint?, signal?, exception?, exit_code?}`. The
`reason` is one of `breakpoint`, `watchpoint`, `step`, `interrupt`,
`signal`, `exception`, `exited` or `detached`.

State rules: `debug.step`, `debug.registers.*` and `debug.memory.*` on a
running target return `bad_state`. Exactly one `debug.stopped` follows every
`debug.continue`, unless the session ends first.

**Amended 2026-12-25.** The [namespace document](../namespaces/debug.md) is
the current contract. It adds fifteen optional methods, and four features that
a provider advertises when it behaves differently from the draft above:

| Feature | What changes |
|---|---|
| `step_out` | `debug.step` takes `out`. |
| `async_step` | `debug.step` may answer that the target is running; the stop arrives as after `debug.continue`. |
| `pull_events` | Nothing is pushed. The provider waits for the target only inside `debug.events.poll`, and `debug.attach` may leave the target running, without a `stop`. |
| `running_access` | Register and memory requests on a running target answer what the backend answers, not `bad_state`. |

How the provider talks to
the target (gdb RSP packets `Z0`, `c`, `s`, `g`, `m`; KDNET; a probe's
API) is the provider's business.

### 7.2 `prove/1`

This covers proof search and proof checking for claims Fission states. The
first claim type is the one `fission-dir::formal` already states: two
fixed-width bit-vector expressions, equal for every input.

**Obligation** (stated by Fission, never by a provider):

```json
{
  "kind": "bv-equivalence",
  "description": "MBA rewrite at 0x401000",
  "artifact_digest": "sha256:5d1e…",
  "semantics": {"version": "fission-pcode-semantics/0", "library_digest": "sha256:a07c…"},
  "statement_digest": "sha256:3f1c…",
  "forms": {
    "fission-bv/0": {"inputs": [32, 32],
                     "lhs": {"op": "add", "bits": 32, "args": [...]},
                     "rhs": {"op": "add", "bits": 32, "args": [{"input": 0}, {"input": 1}]}},
    "lean4-challenge/0": {"toolchain": "leanprover/lean4:v4.36.0",
                          "theorem": "Fission.Obligation.obligation",
                          "source": "/- Generated by fission-dir; do not edit. ... -/\nimport FissionFormal\n..."}
  }
}
```

- `forms` lets a non-Lean prover (an SMT front end, for instance) take the
  structured `fission-bv/0` form, while a Lean prover takes the exact
  challenge text. A provider advertises the forms it accepts in
  `features.forms`. Operator names in `fission-bv/0` are the semantics
  library's names (`add`, `band`, `bxor`, `shl`, `lshr`, `slt`, ...).
- **Semantics library.** The library (`formal/FissionFormal`) belongs to
  Fission. Fission sends it once per session with `prove.library.load
  {digest, files: [{path, text}]}`. Obligations then refer to it by
  `library_digest`. A provider that holds a different library answers
  `stale`. The library is never fetched from anywhere else.

| Method | Params | Result |
|---|---|---|
| `prove.library.load` | `digest`, `files` | `{}`. Fails with `invalid_params` if the files do not hash to `digest`. |
| `prove.solve` | `obligation`, `form`, `timeout_ms`, `progress_token?` | `{status: "solution", solution: {form, source}}` or `{status: "counterexample", model: {inputs: [hex...]}}` or `{status: "unknown", detail}` |
| `prove.check` | `obligation`, `solution`, `policy: {axioms: "strict", kernels: [...]}`, `timeout_ms`, `progress_token?` | `{verdict, reason?, detail?, statement_digest, checker: {toolchain, comparator_digest, kernels: [{name, digest, accepted}]}}` |

- `verdict` uses `fission-dir::formal::Verdict` as its vocabulary:
  `proved`, `rejected` (with `reason`: `illegal_axiom`,
  `statement_mismatch`, `build_failed`, `kernel_rejected`, `bad_export`,
  `other`), `stale`, `unsupported`, `timeout`, `tool_missing`,
  `checker_error`.
- Kernel names in `policy.kernels` and `checker.kernels` are defined by this
  namespace: `lean`, `lean-paranoid`, `lean4lean`, `nanoda`, `con-leche`,
  `con-ron`, one per variant of Fission's `formal::replay::Kernel`. They are
  protocol names, not the binaries' file names or comparator's labels.
- **What Fission does with the answers.**
  - A `counterexample` from `prove.solve` is a *candidate*. Fission replays
    it on its own expression evaluator or emulator before it reports
    anything as different.
  - A `rejected` proof is not a counterexample.
  - `unknown` is not inequivalence.

### 7.3 Callbacks: `analysis/1` offered back

A provider sometimes needs Fission's view of the program. For example, a
kernel-debug provider may want to resolve a symbol in the image under
analysis. The spawner can then list `analysis/1` in `hello.offers`, and the
provider may call the v0 read-only methods back. Callbacks are:

- off by default;
- granted per provider by the policy;
- read-only;
- bounded by the same frame caps and timeouts.

This is where `fission-plugin::worker`'s `host_call` / `read_analysis`
grant model continues. Mutating callbacks (`edit_project`) wait for roadmap
M4's transactional writes.

## 8. Fission-side touch points (sketch only)

Nothing here changes in the Fission repository as part of this RFC. Each
row becomes its own Fission PR after the v1.0.0 tag. Every item is a new flag, a new
`data` field, one new subcommand or a new error code. The first three are
minor changes under `docs/VERSIONING.md`; the error codes depend on Q12.

| Surface | Sketch | Owner (proposed) |
|---|---|---|
| Provider runner | A new crate `fission-provider` (`#![forbid(unsafe_code)]`, dependencies `serde`, `serde_json` and the first-party `fission-plugin-protocol`). It holds the manifest, spawn, `hello`, caps, timeouts, cancellation, launcher delegation and the provenance record. It replaces `fission-plugin::worker` when that crate is deleted. | Fission, new crate (Q1) |
| `fission_cli providers list \| check <id>` | Lists installed manifests. `check` runs `hello` and prints namespaces, features, granted permissions and the confinement report. | `fission-cli` |
| `fission_cli debug --provider <id> --provider-target <json>` | A `ProviderExecutionBackend` implements `ExecutionBackend` over `debug/1`. The flag conflicts with `--emulator`. The `debug capabilities` output gains the provider's features. The provider session lives for one invocation. `debug session --interactive` already reads commands from stdin one at a time, so a live kernel session is one long invocation (Q4). | `fission-dynamic` (adapter), `fission-cli` (flags) |
| `fission_cli verify --tier formal --prover <id> [--checker <id>]` | A new tier value. The existing `all` does not include it, so its meaning does not change. It uses `fission-dir::formal`'s existing obligation export unchanged, and replaces the in-process `LeanChecker` spawn with `prove.check` on a provider. The result is `tiers.formal` with `verdict`, `checker` and `provenance`. It never overrides the ground-truth or symbolic tiers. | `fission-dir`, `fission-cli` |
| `fission_cli mcp` | Later: provider-backed tools (for example `debug_session`) once the CLI flags exist. | `fission-cli` |
| Envelope | New error codes `provider_unavailable` (manifest missing, digest mismatch, handshake failed) and `provider_failed` (crash, timeout, cap). `data.provenance.providers[]` on any command that used one. | `fission-cli` contract |

## 9. Worked examples

`→` is Fission (the spawner) writing to the provider's stdin. `←` is the
provider writing to its stdout. Addresses, digests and register values are
illustrative.

### 9.1 Kernel debugging through a gdbstub

Setup: a QEMU guest started with `-s -S` (a gdbstub on `127.0.0.1:1234`,
halted at reset), running an x86-64 Linux kernel. The user wants to stop at
a syscall handler they found by analysing `vmlinux` with Fission.

```sh
# After P5. Today `debug session` needs a binary path or --attach PID, and
# refuses hw-bp; --provider-target takes the place of both for a provider.
fission_cli --contract v1 debug --provider kd-gdbstub \
  --provider-target '{"kind":"gdb-remote","address":"127.0.0.1:1234"}' \
  session -c "hw-bp 0xffffffff812a4c30" -c continue -c regs -c "read 0xffff888003a1c000 --size 16" -c detach --json
```

```text
→ {"version":1,"id":0,"method":"hello","params":{"protocol":{"min":1,"max":1},"peer":{"name":"fission_cli","version":"1.0.0"},"wants":[{"namespace":"debug","versions":[1]}],"offers":[],"limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}
← {"version":1,"id":0,"result":{"protocol":1,"peer":{"name":"kd-gdbstub","version":"0.1.0"},"namespaces":[{"name":"debug","version":1,"methods":["debug.attach","debug.detach","debug.contexts.list","debug.registers.read","debug.registers.write","debug.memory.read","debug.memory.write","debug.breakpoint.set","debug.breakpoint.remove","debug.breakpoint.list","debug.step","debug.continue","debug.interrupt"],"notifications":["debug.stopped"],"features":{"spaces":["virtual","physical"],"breakpoint_kinds":["software","hardware"],"max_read":65536}}],"capabilities":["debug.attach","debug.detach","debug.contexts.list","debug.registers.read","debug.registers.write","debug.memory.read","debug.memory.write","debug.breakpoint.set","debug.breakpoint.remove","debug.breakpoint.list","debug.step","debug.continue","debug.interrupt"],"limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}
→ {"version":1,"id":1,"method":"debug.attach","params":{"target":{"kind":"gdb-remote","address":"127.0.0.1:1234"}}}
← {"version":1,"id":1,"result":{"arch":"x86_64","language_id":"x86:LE:64:default","contexts":[{"id":"cpu:0","kind":"cpu"},{"id":"cpu:1","kind":"cpu"}],"stop":{"reason":"interrupt","context":"cpu:0","pc":"0xfff0"}}}
→ {"version":1,"id":2,"method":"debug.breakpoint.set","params":{"address":"0xffffffff812a4c30","kind":"hardware"}}
← {"version":1,"id":2,"result":{"id":1}}
→ {"version":1,"id":3,"method":"debug.continue","params":{}}
← {"version":1,"id":3,"result":{}}
← {"version":1,"method":"debug.stopped","params":{"reason":"breakpoint","context":"cpu:1","pc":"0xffffffff812a4c30","breakpoint":1}}
→ {"version":1,"id":4,"method":"debug.registers.read","params":{"context":"cpu:1","names":["RIP","RSP","RDI","RSI","CR3"]}}
← {"version":1,"id":4,"result":[{"name":"RIP","bits":64,"value":"0xffffffff812a4c30"},{"name":"RSP","bits":64,"value":"0xffffc90000a3fe58"},{"name":"RDI","bits":64,"value":"0xffffc90000a3ff58"},{"name":"RSI","bits":64,"value":"0xffff888003a1c000"},{"name":"CR3","bits":64,"value":"0x2f8e000"}]}
→ {"version":1,"id":5,"method":"debug.memory.read","params":{"address":"0xffff888003a1c000","size":16,"context":"cpu:1"}}
← {"version":1,"id":5,"result":{"address":"0xffff888003a1c000","bytes":"2f6574632f7061737377640000000000"}}
→ {"version":1,"id":6,"method":"debug.detach","params":{}}
← {"version":1,"id":6,"result":{}}
→ {"version":1,"id":7,"method":"$/shutdown","params":{}}
← {"version":1,"id":7,"result":{}}
```

Points the transcript pins down:

- **Hardware breakpoint.** The guest is halted at reset, before the kernel
  is mapped, so a software breakpoint cannot be written at that address yet.
  A hardware breakpoint matches on the address alone. The user asked for
  `hw-bp`, and the adapter sends `kind: "hardware"` because the provider
  advertises it. Which kind to use is the caller's choice, and the provider
  never substitutes one for the other.
- **Asynchronous stop.** `debug.continue` answered at once. The stop came
  as a notification on `cpu:1`, which is not the CPU that was current
  before.
- **Register names.** The names are SLEIGH names for `x86:LE:64:default`,
  so Fission can map them onto its register model and lift the instruction
  at `pc` itself.
- **Envelope.** Fission's `--contract v1` output for this run carries
  `data.provenance.providers[0] = {"provider":"kd-gdbstub","version":"0.1.0","sha256":"9b0c…","pinned":true,"confinement":{"network":"declared_only","filesystem":"enforced",...}}`.
- **Failure path.** If the kernel never reaches the breakpoint, the user's
  Ctrl-C makes Fission send `debug.interrupt`. The provider answers `{}`
  and then sends `debug.stopped` with `reason: "interrupt"`. Fission then
  sends `debug.detach` and `$/shutdown`. If the provider hangs instead,
  Fission sends `$/cancel`, waits out the grace period, kills it, and
  reports `provider_failed` with the stderr tail. In that case the
  breakpoint may still be set in the guest. The envelope says so, because
  `debug.detach` never succeeded.

A Windows KDNET provider serves the same `debug/1` namespace, with
`target.kind: "kdnet"` and its own transport. Nothing on the Fission side
changes.

### 9.2 A Lean proof obligation

Setup: Fission lifts a straight-line region whose p-code computes
`(x ^ y) + 2 * (x & y)` on 32-bit inputs, and the rendered pseudocode says
`x + y`. The user asks for a kernel-checked proof that the two agree. Two
providers are installed:

- `lean-search` runs untrusted tactic scripts (it could equally be an
  agent);
- `lean-check` wraps `lake comparator` with the kernel replay set from
  #1349. Its executable digests are pinned in its manifest.

```sh
fission_cli --contract v1 verify ./a.out --addr 0x401000 --tier formal \
  --prover lean-search --checker lean-check --json
```

Fission first builds the obligation and its challenge text with
`fission-dir::formal::export_challenge`. It computes
`statement_digest = sha256:3f1c…` itself.

Session 1, the search provider:

```text
→ {"version":1,"id":0,"method":"hello","params":{"protocol":{"min":1,"max":1},"peer":{"name":"fission_cli","version":"1.0.0"},"wants":[{"namespace":"prove","versions":[1]}],"offers":[],"limits":{"max_frame_bytes":4194304,"max_in_flight":1}}}
← {"version":1,"id":0,"result":{"protocol":1,"peer":{"name":"lean-search","version":"0.1.0"},"namespaces":[{"name":"prove","version":1,"methods":["prove.library.load","prove.solve"],"features":{"forms":["lean4-challenge/0"],"toolchains":["leanprover/lean4:v4.36.0"]}}],"capabilities":["prove.library.load","prove.solve"],"limits":{"max_frame_bytes":4194304,"max_in_flight":1}}}
→ {"version":1,"id":1,"method":"prove.library.load","params":{"digest":"sha256:a07c…","files":[{"path":"FissionFormal.lean","text":"import FissionFormal.PCode\n"},{"path":"FissionFormal/PCode.lean","text":"…"}]}}
← {"version":1,"id":1,"result":{}}
→ {"version":1,"id":2,"method":"prove.solve","params":{"form":"lean4-challenge/0","timeout_ms":120000,"progress_token":"s1","obligation":{"kind":"bv-equivalence","description":"MBA rewrite at 0x401000","artifact_digest":"sha256:5d1e…","semantics":{"version":"fission-pcode-semantics/0","library_digest":"sha256:a07c…"},"statement_digest":"sha256:3f1c…","forms":{"lean4-challenge/0":{"toolchain":"leanprover/lean4:v4.36.0","theorem":"Fission.Obligation.obligation","source":"/- Generated by fission-dir; do not edit. … -/\nimport FissionFormal\n\nnamespace Fission.Obligation\n\ndef lhs (x0 : BitVec 32) (x1 : BitVec 32) : BitVec 32 :=\n  …\n\ndef rhs (x0 : BitVec 32) (x1 : BitVec 32) : BitVec 32 :=\n  …\n\ntheorem obligation : ∀ (x0 : BitVec 32) (x1 : BitVec 32), lhs x0 x1 = rhs x0 x1 := by\n  sorry\n\nend Fission.Obligation\n"}}}}}
← {"version":1,"method":"$/progress","params":{"token":"s1","message":"trying kernel tactics"}}
← {"version":1,"id":2,"result":{"status":"solution","solution":{"form":"lean4-challenge/0","source":"… theorem obligation : ∀ (x0 : BitVec 32) (x1 : BitVec 32), lhs x0 x1 = rhs x0 x1 := by\n  intros\n  simp only [Fission.Obligation.lhs, …]\n  all_goals first\n    | rfl\n    | decide\n    | bv_omega\n …"}}}
→ {"version":1,"id":3,"method":"$/shutdown","params":{}}
← {"version":1,"id":3,"result":{}}
```

Session 2, the checker. Fission sends the same obligation it stated, not
anything echoed back by the search provider:

```text
→ {"version":1,"id":0,"method":"hello","params":{…"wants":[{"namespace":"prove","versions":[1]}]…}}
← {"version":1,"id":0,"result":{"protocol":1,"peer":{"name":"lean-check","version":"0.1.0"},"namespaces":[{"name":"prove","version":1,"methods":["prove.library.load","prove.check"],"features":{"forms":["lean4-challenge/0"],"toolchains":["leanprover/lean4:v4.36.0"],"axiom_profiles":["strict"],"kernels":["lean","lean-paranoid","lean4lean","nanoda","con-leche","con-ron"]}}],…}}
→ {"version":1,"id":1,"method":"prove.library.load","params":{"digest":"sha256:a07c…","files":[…]}}
← {"version":1,"id":1,"result":{}}
→ {"version":1,"id":2,"method":"prove.check","params":{"obligation":{…same object as above…},"solution":{"form":"lean4-challenge/0","source":"…"},"policy":{"axioms":"strict","kernels":["lean","nanoda"]},"timeout_ms":600000,"progress_token":"c1"}}
← {"version":1,"method":"$/progress","params":{"token":"c1","message":"comparator: building challenge and solution in bwrap"}}
← {"version":1,"method":"$/progress","params":{"token":"c1","message":"replaying export through nanoda"}}
← {"version":1,"id":2,"result":{"verdict":"proved","statement_digest":"sha256:3f1c…","checker":{"toolchain":"leanprover/lean4:v4.36.0","comparator_digest":"sha256:77aa…","kernels":[{"name":"lean","digest":"sha256:0be1…","accepted":true},{"name":"nanoda","digest":"sha256:c4d9…","accepted":true}]}}}
→ {"version":1,"id":3,"method":"$/shutdown","params":{}}
← {"version":1,"id":3,"result":{}}
```

Fission then checks that the echoed `statement_digest` equals the one it
computed, and that `kernels` covers the policy's list. Only then does it
print `tiers.formal.verdict: "proved"` with the checker record and both
providers' provenance.

Two negative cases the conformance suite must contain:

- **Statement swapped.** A solution that changes `rhs` (proving an easier
  statement) comes back from `prove.check` as
  `{"verdict":"rejected","reason":"statement_mismatch",...}`. Fission
  prints `rejected`, never `proved`, and never "not equivalent".
- **Stale library.** A checker holding a different library digest answers
  `prove.library.load` with `invalid_params`, or a later `prove.check` with
  `stale`. Fission prints `stale` and asks for nothing else.

An SMT provider that accepts `fission-bv/0` fits the same flow. Its
`prove.solve` may return `counterexample` with input values, and Fission
replays those values itself before it calls anything different.

## 10. Conformance and milestones

Each standard namespace ships with transcripts, as in section 9, that live
under `tests/transcripts/<namespace>/`. A conformance runner replays the
Fission side of a transcript against a provider and compares the answers
field by field (ignoring fields marked illustrative). Every namespace must
also have these negative controls:

- an oversized frame;
- a hang past the timeout, which must end in a kill;
- a crash mid-request;
- an unknown parameter, which must give `invalid_params`;
- a v0 `hello` against a v1 peer;
- a v1 `hello` against the v0 reference host.

Milestones (this repository first, Fission second):

| # | Where | What |
|---|---|---|
| P1 | here | v1 framing, `hello`, notifications, `$/*`, error codes. The protocol crate, the Rust SDK and the Python client speak v1 and still default to v0 behaviour against a v0 peer. The reference host serves `analysis/1` over v1. Transcript runner. |
| P2 | here | `prove/1` schemas and a reference `lean-check` provider under `providers/` that wraps `lake comparator`. Lean lives only in that provider's environment, and CI installs it for that job only. |
| P3 | Fission | `fission-provider` crate, `providers list/check`, `verify --tier formal`. |
| P4 | here | `debug/1` schemas and a reference `kd-gdbstub` provider using only `std::net`, tested against QEMU's gdbstub in CI. |
| P5 | Fission | `ProviderExecutionBackend`, `debug --provider`. |

## 11. Alternatives considered

- **In-process dylibs.** Rejected. This is exactly what is being removed:
  `unsafe`, an unstable Rust ABI, and one provider crash takes Fission down
  with it.
- **WebAssembly components.** Rejected for now. It needs a WASM runtime
  (a large new production dependency), and both motivating providers need
  OS access anyway (sockets, the Lean toolchain).
- **Literal JSON-RPC 2.0, or MCP.** v1 deliberately has JSON-RPC's three
  message kinds, so a bridge is mechanical. Adopting
  `"jsonrpc":"2.0"` literally would break v0's `version` framing for no
  gain. MCP is model-facing (tools for an agent) rather than a typed
  contract between programs, and Fission already serves it separately
  (`fission_cli mcp`). This is open question Q6.
- **gRPC or protobuf.** Rejected. It means new dependencies and code
  generation, and gives up v0 compatibility.
- **Debug Adapter Protocol as the `debug` namespace.** Rejected as the core
  namespace. DAP is source-level and IDE-oriented, uses `Content-Length`
  framing, and has no notion of physical memory or SLEIGH register names.
  A DAP bridge can be a provider. GDB RSP is likewise a transport a
  provider speaks, not the API.

## 12. Open questions for the owner

Each question has a recommended answer. The draft above assumes the
recommendation.

**Decision (2026-12-08):** the owner accepted Q1–Q12 as recommended. The
answers below are the decisions.

1. **Q1. Does Fission depend on `fission-plugin-protocol`, or keep its own
   copy of the wire types?**
   - **Recommended:** depend on it, pinned by version. It is first-party,
     Apache-2.0, and its only dependencies are `serde` and `serde_json`,
     which Fission already has, so there is no new third-party dependency.
     A copy would drift; this repo already shipped a host that did not work
     against the real CLI (fixed in #4).
   - The runner goes in a new `fission-provider` crate with
     `#![forbid(unsafe_code)]`.
2. **Q2. How are rlimits and sandboxes applied without `unsafe`?**
   - **Recommended:** delegate to an external launcher the policy names:
     `bwrap` or `prlimit` on Linux, `sandbox-exec` on macOS. Windows is
     reported `unconfined` until a launcher exists.
   - Do not port `worker.rs`'s `pre_exec` rlimits. The confinement report
     always says what was actually enforced.
3. **Q3. Who grants a provider's permissions, such as network access for
   kernel debugging?**
   - **Recommended:** installing the manifest in the providers directory,
     together with naming the provider in an explicit `--provider` flag, is
     the grant.
   - No interactive prompts (the CLI is agent-first). `providers check`
     shows the permissions, and every envelope records them.
4. **Q4. Can a provider session outlive one `fission_cli` invocation?**
   Interactive kernel debugging would like that.
   - **Recommended:** not in 1.x. A session lasts one invocation or the
     life of the `mcp` server. `debug session --interactive` already keeps
     one machine alive while it reads commands from stdin, which covers
     interactive use. A
     persistent daemon needs its own RFC: who owns it, and how it is found
     and stopped.
5. **Q5. Does a provider's `proved` count as Fission evidence?**
   - **Recommended:** yes, but only from a `prove.check` provider whose
     executables are pinned by digest, and with the checker record printed
     beside the verdict.
   - `formal` is its own tier: `all` does not include it, and it never
     overrides ground-truth or symbolic results.
6. **Q6. Adopt literal JSON-RPC 2.0 for v1?**
   - **Recommended:** no. Keep the `version` integer framing and mirror
     JSON-RPC's message kinds. A JSON-RPC bridge is a small adapter if
     someone needs one.
7. **Q7. How are bytes encoded in v1?**
   - **Recommended:** lowercase hex strings in every new namespace. v0's
     `memory.read` keeps its number array, because changing it would break
     v0 clients.
8. **Q8. How does a namespace go from major 1 to major 2?**
   - **Recommended:** the new major gets suffixed method names (`debug2.*`),
     and a provider may serve both. This is easier to debug from a
     transcript than a per-session switch, where the same method name means
     different things in different sessions.
9. **Q9. Who may define standard namespaces?**
   - **Recommended:** only an RFC in this repository, with your approval.
     Vendors use `x-<vendor>.`, and promotion to a standard name goes
     through an RFC.
10. **Q10. Should the consumer direction stop running one CLI process per
    method, with `fission_cli` itself becoming the spawnee (roadmap M1)?**
    - **Recommended:** yes, but in a separate RFC after P1. v1 is designed
      so that `fission_cli` can later be a spawnee directly, replacing
      `fission-plugin-host --binary`.
11. **Q11. Rename the repository now that it covers providers?**
    - **Recommended:** keep `fission-plugin-api` and the crate names for
      1.x, and describe it as Fission's extension protocol. Renaming is
      churn with no technical benefit until crates are published.
12. **Q12. Is a new CLI error code a minor change?** Fission's
    `docs/VERSIONING.md` lists new flags and additive JSON fields as minor,
    and says removing or changing an error code needs a major, but it does
    not say whether *adding* one is minor. Section 8 needs two
    (`provider_unavailable`, `provider_failed`).
    - **Recommended:** state in `VERSIONING.md` that new error codes are
      minor and that clients must treat an unknown code as a generic
      failure. The note lands in Fission's post-1.0 versioning-discipline
      PR, before any provider error code ships (Fission's main holds still
      until the v1.0.0 tag). The alternative is to reuse an existing code and put
      the detail in the `error` object.
