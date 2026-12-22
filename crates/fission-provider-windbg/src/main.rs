//! Stdio JSON-lines entrypoint for `fission-provider-windbg` (RFC 0001 v1).

use fission_plugin_protocol::{
    codes, Error, Outcome, Request, Response, DEFAULT_MAX_FRAME_BYTES, VERSION_V1,
};
use fission_provider_windbg::DebugProvider;
use std::io::{self, BufRead, Write};

fn write_line(out: &mut impl Write, value: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *out, value).map_err(io::Error::other)?;
    out.write_all(b"\n")?;
    out.flush()
}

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
        if line.len() > DEFAULT_MAX_FRAME_BYTES as usize {
            let _ = write_line(
                &mut out,
                &Response {
                    version: VERSION_V1,
                    id: 0,
                    outcome: Outcome::Err {
                        error: Error::new(
                            codes::RESOURCE_EXHAUSTED,
                            "frame exceeds max_frame_bytes",
                        ),
                    },
                },
            );
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(err) => {
                let _ = write_line(
                    &mut out,
                    &Response {
                        version: VERSION_V1,
                        id: 0,
                        outcome: Outcome::Err {
                            error: Error::new(codes::TRANSPORT, format!("malformed frame: {err}")),
                        },
                    },
                );
                break;
            }
        };

        let result = provider.handle_request(&req);
        if write_line(&mut out, &result.response).is_err() {
            break;
        }
        for note in &result.notifications {
            if write_line(&mut out, note).is_err() {
                return;
            }
        }
        if result.close_after_response {
            break;
        }
    }
}
