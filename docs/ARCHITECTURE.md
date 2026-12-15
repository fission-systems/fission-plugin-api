# Architecture

## ADR-0001: compatibility above a stable semantic host boundary

Fission's internal PluginAPI currently exposes binary metadata, functions, memory, decompilation and disassembly as Rust traits. It is not a stable cross-language ABI. Keep the core authoritative; do not expose Rust trait object layout or pin consumers to internal IR structures.

- Protocol: typed values, version, request IDs, capability discovery, explicit failures.
- Native SDK: Rust transport and typed data; Python SDK and future Java binding share the wire contract.
- Host: fixture for reproducible conformance; CLI bridge for initial actual analysis; eventually an in-process Fission adapter with immutable snapshots and transactions.
- Profiles: distinct source-compatible namespaces and object models. Never map one tool's IR to another by pretending the semantics are identical.
- Worker: separate process for failure containment. OS-level sandboxing, resource limits, timeouts and permission enforcement are future work. Trusted scripts only for this bootstrap.

## Semantic boundaries

Use stable address-space-qualified handles in the future (v0 only supports a single flat 64-bit VA space). Distinguish file bytes, mapped bytes and runtime memory. Distinguish not-found from unsupported. Future mutations require a session revision, optimistic concurrency and atomic commit/rollback. Events require ordering and cancellation semantics.

For decompiler IR, represent provenance and loss explicitly. Hex-Rays microcode/CTree, Ghidra P-code/HighFunction, BN IL and angr AIL are different contracts; an adapter must document unsupported constructs. Do not synthesize a plausible but wrong analysis result.

## Integration

The CLI bridge reads Fission's `--contract v1` envelope (`fission-cli/1`, `schema_version` 1) and the `list` and `hex` payloads it publishes as JSON Schemas (`fission_cli schema list|hex`, `docs/schemas/` in Fission). It does not use `fission-analysis-protocol`'s `FunctionsResponse`, which belongs to Fission's HTTP backends and is not what `list` emits. Fission is the canonical owner of these shapes; this repository pins a release (`fission.pin.json`) and checks it in CI. Fission's own out-of-process worker runner (`fission-plugin::worker`, trust tier `IsolatedExternalWorker`) is a different protocol in the opposite direction: Fission is the host that spawns a worker and mediates its callbacks (`host_call` / `read_analysis`) through capability grants. Protocol v0 here is a client-side compatibility runtime that calls the CLI. Converging the two is future work (see the roadmap) and needs the CLI to expose that runner first. The native host should wrap fission-plugin contracts and fission-analysis-db rather than fork analysis implementations. Avoid a dependency cycle: shared protocol types are independent of the Fission engine.

## Security / licensing

Protocol v1 (accepted RFC 0001) keeps this boundary and adds `hello` version negotiation, versioned namespaces (`analysis/1` keeps the v0 method names), notifications, `$/*` lifecycle methods and the v1 error vocabulary. The reference host, Rust SDK and Python client support both v1 and the v0 session rules; provider manifests, permissions, confinement and the Fission-side runner remain future work.

Use independently authored shims against documented public interfaces. Do not redistribute proprietary SDK binaries, headers or plugin code without permission. Each plugin retains its license. Native binary plugins and GUI-dependent plugins are out of scope for v0. No product license bypass is intended.
