# fission-plugin-sdk

Synchronous Rust client SDK for the Fission plugin protocol.

Part of the [Fission Plugin API](https://github.com/fission-systems/fission-plugin-api) workspace.
The SDK is transport-agnostic: it works over any `BufRead`/`Write` JSON-lines
connection and negotiates v1 with an automatic v0 fallback.
