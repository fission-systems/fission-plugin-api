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
| functions.list | {} | array of address/name/size records |
| memory.read | address, size (max 1 MiB) | byte array; wholly mapped range or error |

## Fission backend (`--binary`)

| Method | Fission CLI call | Fields read |
| --- | --- | --- |
| functions.list | `--contract v1 --no-db list BINARY --json` | `data[]`: `address` (canonical hex string), `name`, `size` |
| memory.read | `--contract v1 --no-db hex BINARY --addr A --count N --json` | `data`: `address`, `length`, `bytes` (lowercase hex pairs) |

Every envelope must carry `contract: "fission-cli/1"`; a successful one must carry `schema_version: 1`, or the call fails with `backend`. A `hex` read stops at the end of its section, so `length < size` is reported as `unmapped`. Fission's `address_unmapped` error maps to `unmapped`; Fission releases before that code (v0.6.0 and earlier) report an unmapped address as `unclassified`, which surfaces here as `backend`. The function list is fetched once per host session.

Error codes: version_mismatch, invalid_params, unmapped, unsupported, backend, transport (client-side). Clients must negotiate capability before use; hosts still enforce it. No arbitrary execution or mutation RPC.
