//! Stdio JSON-lines entrypoint for `fission-provider-windbg` (RFC 0001 v1).

use fission_provider_windbg::{serve, DebugProvider};
use std::io;
use std::sync::mpsc::sync_channel;

fn main() {
    #[cfg(target_os = "windows")]
    let backend = fission_provider_windbg::dbgeng::DbgEngBackend::new();
    #[cfg(not(target_os = "windows"))]
    let backend = fission_provider_windbg::stub::UnsupportedBackend;

    // Reading blocks, and DbgEng must be used from one thread only, so the
    // reader gets its own.
    let (sender, lines) = sync_channel(1);
    std::thread::spawn(move || {
        for line in io::stdin().lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    let mut provider = DebugProvider::new(backend);
    // A failed write means that the peer is gone. Either way the session is
    // over, and dropping the provider releases the target.
    let _ = serve(&mut provider, &lines, &mut io::stdout().lock());
}
