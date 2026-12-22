# Roadmap

- M0 (bootstrap, done): versioned protocol, Rust SDK, Python worker, fixture host, real CLI function discovery and byte reads, CI parity with a pinned Fission release.
- M0.5 (done): read-only analysis methods over the published CLI contract (binary info, sections, imports/exports, strings, disassembly, decompilation, xrefs), a shared program model under every profile, the radare2 r2pipe profile, and per-profile conformance scripts with exact expected output.
- M1: native host adapter or persistent headless session (one load per run instead of one CLI process per method; decide whether it speaks Fission's `fission-plugin::worker` protocol), stable snapshots, types, endianness and language id in `binary.info`, deterministic errors, OS sandbox and timeout. RFC 0001 P1 is implemented here (v1 framing, `hello`, `analysis/1`, notifications, `$/*`, error codes, v1 SDK clients and transcript runner); crash/hang/timeout negative controls and provider manifests belong to M1 and the provider runner.
- M2: IDAPython and Binary Ninja source API expansion; events and read-only analysis conformance.
- M3: Ghidra Java/headless script host and angr CFG/knowledge base integration; pinned target API versions.
- M4: transactional analysis DB writes, annotations, names and types; permission scopes and rollback. The experimental `edit/1` namespace and fixture-host transaction overlay (optimistic revisions, staging, atomic commit, rollback, snapshot; see RFC 0002) are implemented; Fission analysis-db persistence and permission enforcement remain.
- M5: explicit IR mappings and hook lifecycle; differential semantic checking.
- M6: emulator/solver state integration, advanced plugin support, published compatibility benchmark.

## Release gates

1. Reproducible synthetic API conformance on every platform.
2. Real Fission CLI integration with pinned version and test binaries.
3. Licensed third-party plugin corpus with observable expected behavior; compare against upstream where lawful and available.
4. Separate counts for supported, unsupported, mismatch, crash, timeout and infrastructure failure. Never omit failures from denominator.
5. Document source compatibility, API coverage and semantic compatibility independently.
