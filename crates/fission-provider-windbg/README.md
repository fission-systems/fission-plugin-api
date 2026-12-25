# fission-provider-windbg

Out-of-process RFC 0001 `debug/1` provider wrapping Windows DbgEng
(`IDebugClient`, `IDebugControl`, `IDebugDataSpaces`, `IDebugRegisters`,
`IDebugSymbols`, `IDebugSystemObjects`).

On non-Windows hosts the provider fails closed with `codes::UNSUPPORTED`.
Part of the [Fission Plugin API](https://github.com/fission-systems/fission-plugin-api)
workspace; see [`docs/rfcs/0001-general-extension-protocol.md`](https://github.com/fission-systems/fission-plugin-api/blob/main/docs/rfcs/0001-general-extension-protocol.md)
for the `debug/1` contract.

## What DbgEng cannot do

The provider refuses these rather than doing something else and reporting
success:

| Request | Error |
| --- | --- |
| `debug.continue` with `context` (the engine resumes every context) | `unsupported` |
| A breakpoint with `space: "physical"` | `unsupported` |
| A `software` breakpoint on memory that cannot be read (none, no access, or a guard page) | `unmapped` |
| A `software` breakpoint on memory that cannot be written, such as `.rdata` (`hardware` can be set there) | `unsupported` |
| `access` on a breakpoint other than `watch` | `invalid_params` |
| `size` on a `software` breakpoint, or other than 1 on a `hardware` one | `invalid_params` |
| A fifth `hardware` or `watch` breakpoint (x86 has four debug registers) | `resource_exhausted` |
| Reading or writing `ymm0`–`ymm31` or `zmm*` whole (`ymm0l` and `ymm0h` can be read) | `unsupported` |
| A register value wider than the register | `invalid_params` |
| A `context` the target does not have | `not_found` |
| Attaching to a processor other than x86, x86-64 or AArch64 | `unsupported` |
