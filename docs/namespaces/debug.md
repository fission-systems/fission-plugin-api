# `debug/1`: live targets

`debug/1` controls a live target: a user process, a kernel behind a gdbstub or
KD link, or a bare-metal target behind a probe. This document is the contract.
[RFC 0001](../rfcs/0001-general-extension-protocol.md) gives the background,
the framing and the lifecycle rules.

The same shapes are given as Rust types (`fission_plugin_protocol::debug`), as
a JSON Schema ([`schemas/debug/1`](../../schemas/debug/1/debug.schema.json)) and
as transcripts ([`tests/transcripts/debug`](../../tests/transcripts/debug)).

## Conventions

- A provider lists the methods it serves in `hello`. Every method is optional;
  a caller does not call one that is not listed.
- A callee rejects an unknown parameter with `invalid_params`. A caller sends
  an optional parameter marked *(feature)* only when the provider advertises
  that feature, and a callee that does not advertise it rejects it in the same
  way. A caller ignores unknown result fields.
- An **address** is canonical lowercase hex with `0x`: `"0x401000"`. **Bytes**
  are lowercase hex without `0x`: `"4889e5"`. A **register value** is written
  like an address.
- A **context id** is an integer or a string. It is opaque: a caller sends it
  back as it received it.
- A **breakpoint id** is an integer.

## State

A session starts *detached*. `debug.attach` or `debug.launch` makes it
*stopped* or *running*. A target is *running* after `debug.continue` until its
stop is reported.

- A method that needs a target answers `bad_state` when there is none.
- `debug.step`, `debug.registers.*` and `debug.memory.*` answer `bad_state`
  while the target runs, unless `features.running_access` lets the backend
  decide. A provider may answer `bad_state` to `debug.breakpoint.*` and
  `debug.modules.*` then too.
- A stop with reason `exited` or `detached` returns the session to *detached*.
- `$/shutdown` releases the target. A failed release is reported as an error
  and keeps the session, so the caller knows the target is still held.

## Stops and events

Without `features.pull_events`, the provider watches a running target and
sends exactly one `debug.stopped` notification, carrying a `Stop`, after every
`debug.continue`, unless the session ends first.

With `features.pull_events`, nothing is pushed. The provider waits for the
target only inside `debug.events.poll`, which answers the next event or
nothing. Some debuggers need this: on Windows every thread stays stopped from
the moment an event is received until the next continue, so events must be
taken only when the client asks.

An event taken this way leaves the target stopped until `debug.continue`,
whatever its type: a loaded module no less than a breakpoint. The caller
continues before it polls again. The exception is a stop with reason `exited`
or `detached`, which ends the session.

### `Stop`

| Field | Type | |
|---|---|---|
| `reason` | string | `breakpoint`, `watchpoint`, `step`, `interrupt`, `signal`, `exception`, `exited` or `detached` |
| `context` | context id | may be absent with `exited` or `detached` |
| `pc` | address | may be absent with `exited` or `detached` |
| `breakpoint` | integer | optional |
| `signal` | integer | optional |
| `exception` | integer | optional; the OS exception code |
| `first_chance` | boolean | optional, with `exception` |
| `exit_code` | integer | optional, with `exited` |

### `Event`

An object tagged by `type`. A caller ignores a type it does not know.

| `type` | Other fields |
|---|---|
| `stop` | `stop`: a `Stop` |
| `process_created` | `pid`, `context` |
| `thread_created` | `context` |
| `thread_exited` | `context` |
| `module_loaded` | `base` (address), `name`, `context?` |
| `module_unloaded` | `base`, `context?` |
| `output` | `message`: text the target sent to the debugger; `context?` |

`context` on a module or output event is the context that raised it, when the
debugger says which. A caller that keeps a selected context selects the context
of an event that names one, as it does for a stop.

A process exit is a `stop` with reason `exited`.

## Target and execution

| Method | Params | Result |
|---|---|---|
| `debug.capabilities` | | The host's capability report, passed through: at least `schema_version`, `backend`, `availability` and `operations` |
| `debug.attach` | `target`: object with a string `kind` | `arch`, `language_id`, `contexts` (list of `Context`), `stop?` |
| `debug.launch` | `program`, `args?` (list of strings) | `pid` |
| `debug.detach` | | `{}`. Removes the provider's breakpoints and resumes the target unless `features.detach_keeps_stopped` |
| `debug.terminate` | | `{}` |
| `debug.continue` | `context?` | `{}` at once |
| `debug.interrupt` | | `{}`; a stop with reason `interrupt` follows. `bad_state` unless the target runs |
| `debug.step` | `context`, `over?` (`features.step_over`), `out?` (`features.step_out`) | a `Stop`, or `{"running": true}` |
| `debug.events.poll` | `timeout_ms` | `event`: an `Event`, or `null` when none arrived in time |

`target` is defined by the provider, except for a user process by id:
`{"kind": "pid", "pid": 1234}`.

The `stop` of `debug.attach` is where the target stopped. It is absent only
when the attach leaves the target running, which a provider with
`features.pull_events` may do; the first stop then arrives as an event.

`debug.launch` is meant for a built-in provider, which inherits the host's
environment and working directory (RFC 0001 section 6.2). A launched
program's first stop arrives like any other stop or event.

`over` and `out` are not both true; a callee answers `invalid_params`.

`debug.step` normally answers when the step is done. A provider with
`features.async_step` may answer `{"running": true}` when the step cannot
finish inside the call, such as a step over a call; the stop arrives as after
`debug.continue`. A provider without it may answer `timeout` instead, and then
too the target runs and `debug.stopped` follows.

A callee waits at most 30 s for the target within one request, then answers
`timeout`. A caller's default deadline is 40 s; for `debug.events.poll` it adds
`timeout_ms` to it. Before `$/shutdown`, a caller releases the target with
`debug.detach` or `debug.terminate` (RFC 0001 sections 6.2 and 6.4).

## Contexts, registers and memory

| Method | Params | Result |
|---|---|---|
| `debug.contexts.list` | | list of `Context` |
| `debug.registers.read` | `context`, `names?` | list of `{name, bits, value}`; `name` is the SLEIGH register name for `language_id` |
| `debug.registers.write` | `context`, `name`, `value` | `{}` |
| `debug.memory.read` | `address`, `size`, `space?`, `context?`, `partial?` (`features.partial_reads`) | `address`, `bytes`. The whole range or `unmapped`, unless `partial` is true. More than `features.max_read` is `resource_exhausted` |
| `debug.memory.write` | `address`, `bytes`, `space?`, `context?` | `{}` |
| `debug.memory.allocate` | `size`, `address?` | `address` |
| `debug.memory.free` | `address` | `{}` |
| `debug.memory.protection.get` | `address` | `protection`: the target OS's page-protection constant |
| `debug.memory.protection.set` | `address`, `size`, `protection` | `{}` |

`space` is `virtual` (default) or `physical`, as `features.spaces` allows.

A `Context` is `{id, kind, name?, start_address?, is_main?, suspended?}`, with
`kind` `thread` or `cpu`.

## Breakpoints

| Method | Params | Result |
|---|---|---|
| `debug.breakpoint.set` | `address`, `kind` (`software`, `hardware` or `watch`), `access?` (`r`, `w` or `rw`, only for `watch`), `size?`, `space?` | `id` |
| `debug.breakpoint.remove` | `id` | `{}` |
| `debug.breakpoint.list` | | list of `{id, address, kind, enabled, hits?, temporary?}` |
| `debug.breakpoint.enable` | `id`, `enabled` | `changed`: false when the breakpoint was already in that state |

A provider never substitutes one kind of breakpoint for another.

`hits` counts the stops at a breakpoint. `temporary` marks one that the
provider removes by itself, such as the one behind a step over a call.

## Signals

For a target that stopped for a signal (or, on Windows, its own exception)
that is still owed to it.

| Method | Params | Result |
|---|---|---|
| `debug.signal.get` | | `signal`: the pending one, or `null` |
| `debug.signal.discard` | | `signal`: the one discarded, or `null` |

Without a discard, the next resume or detach delivers the signal.

## Modules and identity

| Method | Params | Result |
|---|---|---|
| `debug.modules.list` | | list of `{name, base, size, path?}` |
| `debug.modules.report` | | a `ModuleReport` |
| `debug.modules.exports` | `base` | list of `{name, address, ordinal?}` |
| `debug.modules.imports` | `base` | list of `{module, name?, ordinal?, address}` |
| `debug.identity` | `session_id` | `identity`: an `Identity`, or `null` when the provider cannot bind one |

A `ModuleReport` has `schema_version`, `pid`, `completeness` (`complete` or
`partial`), `modules`, `other_mappings` and `diagnostics`. A module has
`path`, `name`, `device`, `inode`, `mappings` and `address_transform`; a
mapping has `runtime_start`, `runtime_end`, `file_offset`, `permissions` and
`path`. Unknown values are `null`, not absent. `address_transform` is tagged
by `status`: `resolved` (`format`, `analysis_address_domain`,
`runtime_address_domain`, `formula`, `load_bias`), `not_applicable` (`reason`)
or `unavailable` (`reason`).

An `Identity` binds a capture to one process lifetime: `host_id`,
`session_id`, `pid`, `lifetime_token`, `architecture`, unknown ones `null`.

## Features

| Key | Value |
|---|---|
| `spaces` | list: `virtual`, `physical` |
| `breakpoint_kinds` | list: `software`, `hardware`, `watch` |
| `max_read` | largest `debug.memory.read` |
| `partial_reads` | `debug.memory.read` takes `partial` |
| `detach_keeps_stopped` | `debug.detach` leaves the target stopped |
| `step_over` | `debug.step` takes `over` |
| `step_out` | `debug.step` takes `out` |
| `async_step` | `debug.step` may answer `{"running": true}` |
| `pull_events` | stops and events come only from `debug.events.poll` |
| `running_access` | register and memory requests on a running target are passed to the backend |

A missing key means false, or for a list that the provider does not say.

A caller that cannot follow `async_step` or `pull_events` refuses a provider
that advertises it: a running step is not a `Stop`, and a provider that is
polled never sends `debug.stopped`.

## Errors

The codes of RFC 0001 section 5.6. In this namespace: `bad_state` for a method
the state does not allow, `unsupported` for what the target or debugger cannot
do, `not_found` for an unknown context or breakpoint id, `unmapped` for memory
that cannot be read or written, and `target` when the far side of a provider
fails. A failed target operation is never answered with an empty result.
