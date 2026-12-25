# Wire protocol v0 (experimental)

One UTF-8 JSON request per line on stdin, one response per line on stdout. Logs to stderr. Synchronous single-client transport; malformed JSON terminates the reference host. A production host must bound frame sizes, support cancellation and apply resource budgets.

Request:
```json
{"version":0,"id":0,"method":"hello","params":{}}
```

Response:
```json
{"version":0,"id":0,"result":{"backend":"fixture","capabilities":["functions.list","memory.read"]}}
```

Error:
```json
{"version":0,"id":1,"error":{"code":"unsupported","message":"unknown method example"}}
```

Exactly one result/error; version and ID echo the supported protocol and request ID. Addresses use canonical lowercase hexadecimal strings with no leading zeroes (except 0x0). Sizes are nonnegative integers. No floating-point address conversion.

| Method | Parameters | Result |
| --- | --- | --- |
| hello | {} | backend, capabilities |
| functions.list | {} | array of address/name/size/name_is_generic records; `size` 0 means unknown; `name_is_generic` is true when the name was made from the address (or is blank) rather than read from a symbol |
| memory.read | address, size (max 1 MiB) | byte array; wholly mapped range or error |
| binary.info | {} | format, arch, bits, entry (null when the file declares none), image_base, endianness (optional: `little` or `big`) |
| sections.list | {} | name, address, size (in memory), file_offset, file_size, readable, writable, executable |
| imports.list / exports.list | {} | address, name, kind, library (null when unknown) |
| strings.list | {} | address (null when not mapped), file_offset, section (null outside every section), value |
| disasm.function | address (any address inside the function) | function (from `functions.list`), instructions[] of address/bytes/text |
| disasm.range | address, count (max 4096) | instructions[] starting exactly at address |
| decompile.function | address (any address inside the function) | address, name, code, language |
| xrefs.to / xrefs.from | address | from, to (null for a symbol-only relocation), kind, origin, function (enclosing function of the source, or null) |

A function is resolved through the session's `functions.list`: an address no function contains is `not_found`, for every backend, before the engine is asked. Instruction `text` and decompiled `code` are the engine's own syntax.

`xrefs` `kind` is one of `call`, `jump`, `conditional_jump`, `data_read`, `data_write`, `string_ref`, `import_ref`, `export_ref`, `global_symbol`, `relocation`, `unknown`. `origin` says where the row was read from: `instruction`, `data` (a pointer slot or relocation in a data section), `loader_metadata` (a symbol or string table fact, not a use in the program) or `unknown`. Profiles show only `instruction`/`data` rows of the first six kinds as references.

A fixture host advertises only the methods its file has data for; the Fission backend advertises all of them.

## Fission backend (`--binary`)

| Method | Fission CLI call | Fields read |
| --- | --- | --- |
| functions.list | `list BINARY` | `data[]`: `address` (canonical hex string), `name`, `size`, `name_is_generic` (absent in v0.6.0, which leaves such a name blank instead) |
| memory.read | `hex BINARY --addr A --count N` | `data`: `address`, `length`, `bytes` (lowercase hex pairs) |
| binary.info | `info BINARY` | `data`: `format`, `arch`, `bits`, `entry`, `entry_declared` (absent = true), `image_base` |
| sections.list | `info BINARY --sections` | `data[]`: `name`, `virtual_address`, `virtual_size`, `file_offset`, `file_size`, `readable`, `writable`, `executable` |
| imports.list / exports.list | `info BINARY --imports` / `--exports` | `data[]`: `address`, `name`, `kind`, `external_library` |
| strings.list | `strings BINARY` | `data[]`: `string`, `file_offset`, `address` (optional), `section` (null outside every section; absent in v0.6.0 and earlier) |
| disasm.function | `disasm BINARY --function --addr ENTRY` | `data.function.address`, `data.instructions[]`: `address`, `bytes` (space-separated pairs), `instruction`. `function.size` is not read: it is prose when the extent is unknown |
| disasm.range | `disasm BINARY --addr A -n N` | `data[]`: `address`, `bytes`, `instruction` |
| decompile.function | `decomp BINARY --addr ENTRY` | `data[0]`: `address`, `name`, `code` or `error`, `code_language` (absent = C) |
| xrefs.to / xrefs.from | `xrefs BINARY` (once per session, filtered by the host) | `data.refs[]`: `kind`, `source.address` (integer), `source.category` (`instruction.enclosing_function` / `data` / `loader_metadata`), `target.address` (integer; null for a symbol-only relocation, absent in v0.6.0 and earlier) |

Every call is `fission_cli --contract v1 --no-db COMMAND BINARY ... --json`. `info`, the section/symbol/string lists, the function list and the xref index are fetched once per host session.

Every envelope must carry `contract: "fission-cli/1"`; a successful one must carry `schema_version: 1`, or the call fails with `backend`. A `hex` read stops at the end of its section, so `length < size` is reported as `unmapped`. Fission's `address_unmapped` error maps to `unmapped`, `all_items_failed` (a decompilation that produced nothing) to `analysis_failed`, and `function_timeout` to `timeout`. Fission v0.6.0 and earlier have no `address_unmapped` code and report an unmapped address as `unclassified`, which surfaces here as `backend`.

Error codes: version_mismatch, invalid_params, unmapped, not_found, analysis_failed, timeout, unsupported, backend, transport (client-side). Clients must negotiate capability before use; hosts still enforce it. No arbitrary execution or mutation RPC.

# Wire protocol v1

Protocol v1 is a superset of v0 (RFC 0001, accepted). A v1 host still serves
v0 byte for byte when the first request has `version: 0`. The reference host
serves `analysis/1` over v1; the Rust SDK and Python client try v1 first and
reconnect once as v0 when a peer answers `version_mismatch`.

## Framing

- One UTF-8 JSON object per line, `\n` terminated. Logs go to stderr.
- Every message carries `version: 1`.
- Message kinds:

  | Kind | `id` | `method` | `result` or `error` |
  | --- | --- | --- | --- |
  | request | yes | yes | no |
  | response | yes | no | exactly one |
  | notification | no | yes | no |

- Each peer numbers its own requests from 0. A response echoes the request
  `id`. Notifications are delivered in order and never receive a response.
- The reference host reads one request at a time (`max_in_flight: 1`).
  A frame above the receiver's `max_frame_bytes` ends the session with
  `resource_exhausted`. The reference host accepts at most 1 MiB and refuses
  to read frames above 16 MiB.
- A malformed line ends the session. Addresses remain canonical lowercase
  hex strings; bytes in new namespaces use lowercase hex strings (v0
  `memory.read` keeps its JSON number array).

## Version selection and v0 compatibility

The first request fixes the session version:

| First request | Outcome |
| --- | --- |
| `version: 0` | The whole session is v0. Responses carry `version: 0`; `hello` is optional; no notifications or peer requests. |
| `version: 1` method `hello` | The `hello` result selects protocol 1. |
| `version: 1` other method | `invalid_params`, then the connection closes. |
| any other version | `version_mismatch` in a `version: 0` response; no session is opened. |

A v1 client that reaches a v0-only peer gets `version_mismatch` for its v1
`hello`, closes that connection, reconnects (restarting the child process),
and continues as a v0 client. Versions are never mixed on one connection.

## `hello` (v1)

Request:

```json
{"version":1,"id":0,"method":"hello","params":{
  "protocol":{"min":1,"max":1},
  "peer":{"name":"fission_cli","version":"1.0.0"},
  "wants":[{"namespace":"analysis","versions":[1]}],
  "offers":[],
  "limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}
```

Response:

```json
{"version":1,"id":0,"result":{
  "protocol":1,
  "peer":{"name":"fixture","version":"0.1.0"},
  "namespaces":[{"name":"analysis","version":1,
    "methods":["functions.list","memory.read","...","analysis.page"],
    "notifications":[],"features":{"paging":true,"max_page_items":256}}],
  "capabilities":["functions.list","memory.read","...","analysis.page"],
  "limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}
```

- `protocol` is the union range the caller accepts; the highest common
  version is selected. A non-overlapping range is `version_mismatch`; an
  invalid range (`min` 0 or `min > max`) is `invalid_params`.
- `wants` is advisory. The responder lists everything it serves; the caller
  refuses the session if a namespace it needs is absent.
- `capabilities` repeats every method name as a flat list, so simple v0-style
  clients can still test membership.
- Each side's `limits` is the most it accepts. The effective frame cap in each
  direction is the receiver's value.
- Unknown fields in `hello` params are rejected with `invalid_params`.

## Namespaces and tolerance

- A namespace has a lowercase name and one integer major version. Methods are
  `<namespace>.<name>`. A new major gets suffixed method names (`debug2.*`)
  and may be served beside the old one.
- Changes within a major are additive: new method advertised in `methods`,
  new optional parameter advertised through `features`, new result field, new
  `features` key.
- A caller ignores unknown result fields. A callee rejects unknown
  parameters with `invalid_params` (a silently ignored flag would be worse
  than an error).
- v0 methods keep their v0 names and meaning as namespace `analysis/1`:
  `functions.list`, `memory.read`, `binary.info`, `sections.list`,
  `imports.list`, `exports.list`, `strings.list`, `disasm.function`,
  `disasm.range`, `decompile.function`, `xrefs.to`, `xrefs.from`.
- `$` is reserved for protocol methods; unprefixed names belong to the
  standard namespaces; `x-<vendor>.` is for private experiments.
- Namespace contracts: [`debug/1`](namespaces/debug.md) (live targets).

### Paging large list results

`analysis/1` advertises `features: {"paging": true, "max_page_items": 256}`
and adds the `analysis.page` method. A result larger than the receiver's
`max_frame_bytes` must not be sent as one frame; callers that see `paging`
fetch these results page by page:

Request parameters:

| Parameter | Meaning |
| --- | --- |
| `method` | One of `functions.list`, `sections.list`, `imports.list`, `exports.list`, `strings.list`, `xrefs.to`, `xrefs.from` |
| `offset` | Zero-based row offset (default 0) |
| `limit` | Rows to return, 1 through `max_page_items` (default `max_page_items`) |
| `address` | Required only for `xrefs.to` and `xrefs.from` |

Result:

```json
{"items": [ /* rows in the shape of the named method */ ],
 "next_offset": 256}
```

`next_offset` is `null` on the last page. Row order and row shapes are those
of the named method. The original list methods keep their v0 result shape;
when a direct call would exceed the receiver's frame cap the host returns
`resource_exhausted` instead of an oversized frame. Rust and Python clients
automatically use `analysis.page` when the feature is advertised and halve
the page size on `resource_exhausted`.

### Transactional edits (`edit/1`, experimental)

The fixture reference host advertises an `edit/1` namespace for transactional
in-memory analysis overlays. The Fission CLI backend does not advertise it
because the published CLI contract is read-only; calling an `edit.*` method
there returns `unsupported`.

| Method | Parameters | Result |
| --- | --- | --- |
| `edit.begin` | `base_revision?` | `transaction`, `base_revision` |
| `edit.set_name` | `transaction`, `address`, `name` | `{}` |
| `edit.set_annotation` | `transaction`, `address`, `text` | `{}` |
| `edit.set_type` | `transaction`, `address`, `type_name` | `{}` |
| `edit.commit` | `transaction` | `revision`, `changes` |
| `edit.rollback` | `transaction` | `{}` |
| `edit.snapshot` | `{}` | committed `revision`, `names`, `annotations`, `types` |

- A revision starts at 0 and increases only on commit. `edit.begin` with a
  `base_revision` that differs from the current revision fails with
  `bad_state` (optimistic concurrency).
- Writes are staged per transaction and are invisible to analysis calls until
  `edit.commit` succeeds atomically. `edit.rollback` discards staged writes.
- `edit.set_name` targets a function by an address inside its extent and
  requires a non-blank name; committed names appear in `functions.list` and
  `analysis.page`.
- A transaction based on an older revision cannot stage or commit after
  another commit and remains eligible for rollback.
- Permissions and durability are not yet enforced by the fixture host; this is
  the experimental protocol surface for roadmap M4 and the future Fission
  analysis-db adapter.

## Protocol methods

| Method | Kind | Meaning |
| --- | --- | --- |
| `$/cancel` | notification | Best-effort request to cancel request `id`. The request is still answered once. The synchronous reference host finishes its current call before reading it. |
| `$/progress` | notification | Informational progress for a request that passed `progress_token`. |
| `$/log` | notification | Structured diagnostics. stderr remains available. |
| `$/shutdown` | request | Finish or cancel outstanding work, answer `{}`, then exit. |

The reference host accepts and ignores notifications. A notification before a
v1 session is established, or with the wrong version, ends the session. A
second `hello` after the handshake returns `bad_state`.

## Errors

v1 keeps every v0 code and adds:

| Code | Meaning |
| --- | --- |
| `cancelled` | The request was cancelled before it finished. |
| `permission_denied` | The callee needs a permission it was not granted. |
| `resource_exhausted` | A frame, output, memory or rate cap was hit. |
| `bad_state` | The method is not valid in the current state. |
| `target` | The remote side a provider fronts failed. |

`error` may carry an optional `data` object with structured detail. Callers
must tolerate unknown error codes and treat them as `backend`; the Python
client keeps the original in `ProtocolError.raw_code` and the Rust SDK
normalizes it in `Error::normalized`.

## Conformance

Wire transcripts live under `tests/transcripts/<namespace>/*.jsonl`. Each
line is one turn: `send` is the exact JSON message; `expect` (omitted for a
notification the caller sends) is compared recursively, with extra response
fields ignored and an illustrative field marked `"$ignore"`. A line with only
`expect` is a notification the provider sends. `tests/transcript_runner.py`
replays the `analysis` transcripts against the fixture host. The `debug`
transcripts show a provider's side of a session; no host here serves `debug/1`,
so they are checked against the types in `fission_plugin_protocol::debug` and
against [`schemas/debug/1`](../schemas/debug/1/debug.schema.json).
`tests/test_protocol_v1.py` adds negative
controls for a non-`hello` first request, an unknown parameter, an oversized
frame, a protocol-range mismatch and a v0-only peer fallback. Provider
manifests, permissions and confinement are specified in RFC 0001 section 6
and belong to the provider runner milestone; the reference host enforces only
the frame cap and honest error reporting today.
