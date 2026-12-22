# Compatibility policy

Each profile targets documented public source APIs, pinned to explicit versions before release. Current version coverage is not yet measured. No native ABI compatibility claim.

| Target | Priority interfaces | Conformance criteria |
| --- | --- | --- |
| IDA | idautils, idc, ida_bytes, ida_funcs, ida_xref, ida_name | addresses, names, xrefs, byte and sentinel semantics |
| Ghidra | GhidraScript, FlatProgramAPI, Program, Address, FunctionManager | address spaces, iterators, transactions; separate JVM runner |
| Binary Ninja | BinaryView, Function, Symbol, Type, PluginCommand | object lifetime, IL mapping, analysis lifecycle |
| angr | Project, KnowledgeBase, CFG, SimStatePlugin, SimProcedure | CFG, state and solver semantics; do not claim unsupported analysis |
| radare2 | r2pipe `open` / `cmd` / `cmdj` and the JSON forms of `aflj`, `ij`, `iSj`, `izj`, `pdfj`, `pdj`, `axtj` | JSON field names and value types per command; unknown commands refused, not answered with empty output |

Public API references:
- https://python.docs.hex-rays.com/
- https://ghidra.re/ghidra_docs/api/
- https://api.binary.ninja/
- https://docs.angr.io/
- https://book.rada.re/ and https://github.com/radareorg/radare2-r2pipe

Report each plugin with source URL, license, upstream revision, profile version, required capabilities, run command, and outcome. Outcomes: pass, mismatch, unsupported, crash, timeout, infrastructure failure. A script importing successfully does not count as a pass. The measurement corpus and runner live in [`corpus/`](../corpus/README.md); the initial manifest contains the first-party example baseline, and external entries are added with source, license and revision recorded.

## Engine output is Fission's

Every profile answers from one engine. Disassembly syntax, pseudocode, function boundaries, xrefs and strings are Fission's; a profile translates the object model (names, types, iteration, error behaviour), never the analysis. Where a tool's API exposes something Fission does not report (Ghidra P-code, Binary Ninja IL, angr's CFG graph, endianness for multi-byte reads on other architectures), the profile raises `unsupported`.
