# Fission Plugin API

A Rust-first, headless plugin SDK and cross-tool compatibility runtime for [Fission](https://github.com/fission-systems/Fission).

**Status: experimental (protocol v0 and v1).** Protocol v1 (RFC 0001) adds version negotiation, namespaces, notifications and lifecycle methods while keeping v0 sessions byte-compatible. The goal is to run existing IDA Pro, Ghidra, Binary Ninja, angr and radare2 (r2pipe) scripts with minimal modification, without requiring those products for supported operations. This is not full compatibility or binary ABI emulation.

## Architecture

```text
Existing scripts / native SDK clients
          |             |
 IDA / Ghidra / BN / angr / r2 profiles
          |
 Versioned JSON-lines protocol + capabilities
          |
 Rust host (fixture or Fission CLI)
          |
 Fission analysis engine
```

With `--binary`, the host drives Fission's published CLI contract (`fission_cli --contract v1 list|hex|info|strings|disasm|decomp|xrefs ... --json`, contract `fission-cli/1`) for functions, mapped bytes, binary facts, sections, symbols, strings, disassembly, decompilation and cross-references. The Fission release it is checked against is pinned in [`fission.pin.json`](crates/fission-plugin-host/fission.pin.json). All other capabilities must be negotiated. No silent stubs, invented IR, or fabricated analysis results.

## Quick start

```sh
cargo build --workspace
PYTHONPATH=python python3 -m fission_plugin_api --fixture fixtures/minimal.json --profile ida examples/ida_functions.py
PYTHONPATH=python python3 -m fission_plugin_api --binary ./target.bin --profile ida examples/ida_decompile.py
```

Set `FISSION_PLUGIN_HOST` to the built host executable if it is not at `target/debug/fission-plugin-host`. Set `FISSION_CLI` to the Fission CLI executable (default: `fission_cli`).

Run only trusted scripts: the worker is a separate process but **not a security sandbox**. No plugin code is downloaded or executed automatically.

## Current coverage

```sh
PYTHONPATH=python python3 -m fission_plugin_api --binary ./target.bin --profile r2 examples/r2_functions.py ./target.bin
```

| Profile | Experimental implementation | Not implemented |
| --- | --- | --- |
| IDAPython (`ida`) | idautils (Functions, FuncItems, Segments, Strings, XrefsTo/From, CodeRefs/DataRefs), idc, ida_bytes, ida_funcs, ida_segment, ida_name, ida_xref constants, ida_hexrays.decompile (text), ida_ida, ida_nalt, idaapi | ctree/microcode, UI (ida_kernwin), writes, ordinary-flow xrefs, native modules |
| Binary Ninja (`binaryninja`) | `bv` global and `binaryninja.load`, functions, callers/callees, sections, segments, strings, symbols, code/data refs, read, get_disassembly | LLIL/MLIL/HLIL, types, writes, UI, native modules |
| Ghidra (`ghidra`) | FlatProgramAPI globals, Program / FunctionManager / Listing / Memory / ReferenceManager, Function body and call sets, DecompInterface (C text), `pyghidra.open_program` | HighFunction/P-code, language id, transactions, analyzers, Java classes beyond these |
| angr (`angr`) | Project(active binary, auto_load_libs=False), arch, entry, loader.main_object / memory / find_symbol, kb.functions, CFGFast (knowledge base only), Decompiler(...).codegen.text | CFG graph/model, factory, SimState, SimProcedure, solver, AIL |
| radare2 (`r2`) | r2pipe.open / cmd / cmdj for: `aa*` `s` `ij` `aflj` `aflc` `afij` `iSj` `iij` `iEj` `izj` `izzj` `pdfj` `pif` `pdj N` `pi N` `pxj N` `p8 N` `pdg` `pdd` `axtj` `axfj` `q`, each with `@ addr` | every other command, `@@` iterators, `;` chains, text listings (`afl`, `pdf`) |

What every profile shares, because it is one engine underneath:

- Disassembly text is Fission's syntax, and decompiled code is Fission's pseudocode, whichever tool's API asks for it. No profile presents it as Hex-Rays, Ghidra, BN IL, angr AIL or r2ghidra output.
- Functions, xrefs, strings and sections are Fission's analysis. A function with no symbol (Fission marks its name `name_is_generic`, or v0.6.0 leaves it blank) gets the tool's own placeholder name (`sub_401000`, `FUN_00401000`, `fcn.00401000`), derived from the address alone; a real symbol is never renamed, even one that looks generated.
- Byte-order-dependent reads (`get_wide_dword`, `getInt`, ...) use `binary.info.endianness` when the host reports it. x86/x86-64 fall back to little-endian; ARM/AArch64 support both byte orders, so multi-byte reads are refused without an explicit value rather than guessed.
- The host caches analysis lists, function/xref indexes and repeated disassembly/decompilation within one session. Removing one Fission CLI process per uncached operation requires a persistent Fission CLI runner, which remains roadmap M1 and depends on Fission exposing that runner.

These are source-level compatibility subsets; real third-party plugin compatibility has not been measured. Unsupported operations raise errors rather than masquerading as successful.

## Development

```sh
cargo test --workspace
cargo bench --workspace --no-run
cargo build --workspace
PYTHONPATH=python python3 -m unittest discover -s tests -v
# parity with a real Fission CLI (the release in crates/fission-plugin-host/fission.pin.json):
FISSION_CLI=/path/to/fission_cli PYTHONPATH=python python3 -m unittest discover -s tests -p 'test_fission_contract.py' -v
```

Fission's CLI contract is the source of truth. CI downloads the pinned Fission release and checks both its published schemas (`fission_cli schema list|hex`) and the live output through the host; Fission pins the same fields from its side in `crates/fission-cli/tests/integration/plugin_api_contract_cli.rs`. To move to a newer Fission release, bump `crates/fission-plugin-host/fission.pin.json` and let CI confirm.

## Packaging, MSRV and releases

- MSRV: Rust 1.88 (`rust-version` in the workspace manifest and checked in CI).
- `Cargo.lock` is committed; common commands use `--locked` in CI.
- Crate metadata, READMEs and `CHANGELOG.md` are maintained for crates.io packaging.
- Tagging `v*` runs `.github/workflows/release.yml`, which verifies formatting, lint, tests, benchmarks and package contents, builds the reference host for Linux/macOS/Windows, publishes the GitHub release artifacts, and publishes crates to crates.io when `CARGO_REGISTRY_TOKEN` is configured.
- Fuzz targets live in the excluded nested project `fuzz/` and run on a bounded scheduled workflow.

- [Contributor and agent standard](AGENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Wire protocol](docs/PROTOCOL.md)
- [Roadmap and conformance gates](docs/ROADMAP.md)
- [Compatibility matrix](docs/COMPATIBILITY.md)
- [RFCs](docs/rfcs/README.md), including [0001: one protocol for consumers and providers](docs/rfcs/0001-general-extension-protocol.md) (accepted)
- [플러그인 SDK 개발자 가이드 (한국어)](docs/ko/PLUGIN_SDK_GUIDE.md)

This repository is separate from Fission's internal `fission-plugin` crate and the pseudocode post-processing `fission-plugins` project. License: Apache-2.0. Third-party plugins retain their own licenses.
