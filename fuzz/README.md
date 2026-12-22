# Fuzz targets

This nested Cargo project is excluded from the workspace and uses
[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz). It targets non-UTF-8,
malformed JSON and adversarial Fission CLI contract payloads without touching
the network or real binaries.

```sh
cargo +nightly fuzz build
cargo +nightly fuzz run protocol_frames -- -max_total_time=30
cargo +nightly fuzz run host_parsers -- -max_total_time=30
```

Corpus/artifacts directories are created by `cargo fuzz` and are not committed.
A scheduled workflow runs both targets for a short bounded fuzz session.
