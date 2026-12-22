//! Stdio JSON-lines entrypoint for `fission-provider-windbg` (RFC 0001 v1).

use fission_provider_windbg::DebugProvider;
use std::io::{self, BufRead, Write};

fn main() {
    #[cfg(target_os = "windows")]
    let backend = fission_provider_windbg::dbgeng::DbgEngBackend::new();
    #[cfg(not(target_os = "windows"))]
    let backend = fission_provider_windbg::stub::UnsupportedBackend;

    let mut provider = DebugProvider::new(backend);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let result = provider.handle_frame(&line);
        for frame in &result.frames {
            if out.write_all(frame).and_then(|()| out.flush()).is_err() {
                return;
            }
        }
        if result.close {
            break;
        }
    }
}
