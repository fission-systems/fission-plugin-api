# fission-provider-windbg

Out-of-process RFC 0001 `debug/1` provider wrapping Windows DbgEng
(`IDebugClient`, `IDebugControl`, `IDebugDataSpaces`, `IDebugRegisters`,
`IDebugSymbols`, `IDebugSystemObjects`).

On non-Windows hosts the provider fails closed with `codes::UNSUPPORTED`.
Part of the [Fission Plugin API](https://github.com/fission-systems/fission-plugin-api)
workspace; see [`docs/rfcs/0001-general-extension-protocol.md`](https://github.com/fission-systems/fission-plugin-api/blob/main/docs/rfcs/0001-general-extension-protocol.md)
for the `debug/1` contract.
