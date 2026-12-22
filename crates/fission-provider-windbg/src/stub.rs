//! Non-Windows fail-closed backend for `fission-provider-windbg`.

use crate::{
    AttachInfo, BreakpointInfo, BreakpointRequest, DebugContext, DebugTargetBackend, MemorySpace,
    ModuleEntry, RegisterValue, StopInfo,
};
use fission_plugin_protocol::{codes, Error};
use serde_json::Value;
use std::time::Duration;

/// Placeholder backend used on non-Windows hosts where `DbgEng.dll` does not exist.
#[derive(Default)]
pub struct UnsupportedBackend;

impl UnsupportedBackend {
    fn unsupported<T>() -> Result<T, Error> {
        Err(Error::new(
            codes::UNSUPPORTED,
            "WinDbg DbgEng provider requires Windows",
        ))
    }
}

impl DebugTargetBackend for UnsupportedBackend {
    fn attach(&mut self, _target: &Value) -> Result<AttachInfo, Error> {
        Self::unsupported()
    }

    fn detach(&mut self) -> Result<(), Error> {
        Self::unsupported()
    }

    fn list_contexts(&mut self) -> Result<Vec<DebugContext>, Error> {
        Self::unsupported()
    }

    fn read_registers(
        &mut self,
        _context: u64,
        _names: Option<&[String]>,
    ) -> Result<Vec<RegisterValue>, Error> {
        Self::unsupported()
    }

    fn write_register(
        &mut self,
        _context: u64,
        _name: &str,
        _value_hex: &str,
    ) -> Result<(), Error> {
        Self::unsupported()
    }

    fn read_memory(
        &mut self,
        _address: u64,
        _size: usize,
        _space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        Self::unsupported()
    }

    fn write_memory(
        &mut self,
        _address: u64,
        _bytes: &[u8],
        _space: MemorySpace,
        _context: Option<u64>,
    ) -> Result<(), Error> {
        Self::unsupported()
    }

    fn set_breakpoint(&mut self, _req: BreakpointRequest) -> Result<u64, Error> {
        Self::unsupported()
    }

    fn remove_breakpoint(&mut self, _id: u64) -> Result<(), Error> {
        Self::unsupported()
    }

    fn list_breakpoints(&mut self) -> Result<Vec<BreakpointInfo>, Error> {
        Self::unsupported()
    }

    fn step(&mut self, _context: u64, _over: bool) -> Result<StopInfo, Error> {
        Self::unsupported()
    }

    fn continue_exec(&mut self, _context: Option<u64>) -> Result<(), Error> {
        Self::unsupported()
    }

    fn poll_stop(&mut self, _timeout: Duration) -> Result<Option<StopInfo>, Error> {
        Self::unsupported()
    }

    fn interrupt(&mut self) -> Result<(), Error> {
        Self::unsupported()
    }

    fn list_modules(&mut self) -> Result<Vec<ModuleEntry>, Error> {
        Self::unsupported()
    }
}
