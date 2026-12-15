//! Reference host library for the Fission plugin protocol.
//!
//! The runnable host binary lives in `src/main.rs`. This library exposes the
//! Fission CLI contract parser so integration tests and benchmarks can call
//! it directly without starting a host process.
//!
//! # Example
//! ```
//! use fission_plugin_host::fission::decode_hex;
//!
//! assert_eq!(decode_hex("0a0b").unwrap(), [10, 11]);
//! assert!(decode_hex("0A").is_err());
//! ```
pub mod fission;
