# Changelog

All notable changes to this project are documented in this file. The project
follows semantic versioning for published crates; the wire protocol version is
documented separately in [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## [Unreleased]

### Added

- `fission-provider-windbg`: out-of-process RFC 0001 `debug/1` provider
  wrapping Windows DbgEng, with fail-closed unsupported stubs on other hosts.

## [0.1.0] - 2026-12-22

### Added

- Protocol v1 framing, `hello` version negotiation, `analysis/1` namespace,
  notifications, `$/*` lifecycle methods, error data and v1 error codes.
- `analysis.page` pagination with `paging` and `max_page_items` features for
  large list results.
- Rust SDK with v1 negotiation, v0 fallback, notification queue, typed analysis
  methods, paging and chunked memory reads.
- Reference host with fixture and Fission CLI backends, session caches,
  function/xref indexes, optional `binary.info.endianness` metadata and
  frame-limit enforcement.
- Python compatibility client and profiles for IDA, Ghidra, Binary Ninja,
  angr and radare2.
- Validation standard, per-crate `AGENTS.md`, integration/regression/property/
  snapshot tests and micro/scaling/allocation benchmarks.
- Quality CI gates and pinned/latest Fission CLI parity checks.

### Fixed

- Large analysis list responses no longer fail with `resource_exhausted`
  under the default 1 MiB frame limit.
- ARM/AArch64 multi-byte reads require explicit endianness metadata instead of
  assuming little-endian.
- Profile xref filters accept only `instruction` and `data` origins.

[Unreleased]: https://github.com/fission-systems/fission-plugin-api/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/fission-systems/fission-plugin-api/releases/tag/v0.1.0
