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
| binary.info | {} | format, arch, bits, entry (null when the file declares none), image_base |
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
