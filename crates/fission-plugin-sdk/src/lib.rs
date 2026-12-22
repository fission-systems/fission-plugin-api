//! Synchronous native SDK over a caller-provided JSON-lines transport.
//!
//! v0 compatibility is the default (`Client::new`). A v1 consumer negotiates
//! by sending `hello` with protocol 1; `negotiate` also reconnects and falls
//! back to v0 when the peer answers `version_mismatch`.
//!
//! # Example
//! ```
//! use fission_plugin_sdk::Client;
//! use std::io::Cursor;
//!
//! let response = b"{\"version\":0,\"id\":0,\"result\":[]}\n";
//! let mut client = Client::new(Cursor::new(&response[..]), Vec::new());
//! assert!(client.functions().unwrap().is_empty());
//! ```
use fission_plugin_protocol as protocol;
use fission_plugin_protocol::{codes, Notification, Outcome, Request, Response};
pub use fission_plugin_protocol::{
    BinaryInfo, Decompiled, EditBeginResult, EditCommitResult, EditSnapshot, Error, Function,
    FunctionDisassembly, Hello, HelloParams, HelloV1Result, Instruction, Limits, NamespaceInfo,
    NamespaceRef, Page, Peer, Section, StringItem, Symbol, VersionRange, Xref,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub const VERSION: u32 = protocol::VERSION;
pub const VERSION_V1: u32 = protocol::VERSION_V1;

/// The result of protocol negotiation on a new connection.
#[derive(Debug, Clone)]
pub enum Negotiated {
    V0(Hello),
    V1(HelloV1Result),
}

impl Negotiated {
    pub fn capabilities(&self) -> &[String] {
        match self {
            Self::V0(hello) => &hello.capabilities,
            Self::V1(hello) => &hello.capabilities,
        }
    }

    pub fn version(&self) -> u32 {
        match self {
            Self::V0(_) => protocol::VERSION_V0,
            Self::V1(_) => protocol::VERSION_V1,
        }
    }
}

pub struct Client<R, W> {
    reader: R,
    writer: W,
    next_id: u64,
    version: u32,
    max_frame_bytes: usize,
    peer_max_frame_bytes: usize,
    notifications: Vec<Notification>,
    paging: bool,
    max_page_items: u64,
}

impl<R: BufRead, W: Write> Client<R, W> {
    /// A v0 client, kept for existing callers. `hello` is optional in v0.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            next_id: 0,
            version: protocol::VERSION_V0,
            max_frame_bytes: protocol::MAX_FRAME_BYTES_CEILING as usize,
            peer_max_frame_bytes: protocol::MAX_FRAME_BYTES_CEILING as usize,
            notifications: Vec::new(),
            paging: false,
            max_page_items: 256,
        }
    }

    /// A v1 client. Send `hello_v1` before any other method.
    pub fn v1(reader: R, writer: W) -> Self {
        let mut client = Self::new(reader, writer);
        client.version = protocol::VERSION_V1;
        client
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    /// Notifications received while waiting for responses, in arrival order.
    pub fn notifications(&self) -> &[Notification] {
        &self.notifications
    }

    pub fn take_notifications(&mut self) -> Vec<Notification> {
        std::mem::take(&mut self.notifications)
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, Error> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| Error::new(codes::TRANSPORT, "id exhausted"))?;
        let req = Request {
            version: self.version,
            id,
            method: method.into(),
            params,
        };
        let mut frame = serde_json::to_vec(&req).map_err(transport)?;
        if frame.len() > self.peer_max_frame_bytes {
            return Err(Error::new(
                codes::RESOURCE_EXHAUSTED,
                format!(
                    "request exceeds peer max_frame_bytes {}",
                    self.peer_max_frame_bytes
                ),
            ));
        }
        frame.push(b'\n');
        self.writer.write_all(&frame).map_err(transport)?;
        self.writer.flush().map_err(transport)?;
        loop {
            let line = read_frame(&mut self.reader, self.max_frame_bytes)?
                .ok_or_else(|| Error::new(codes::TRANSPORT, "peer closed its output"))?;
            let value: Value = serde_json::from_str(&line).map_err(transport)?;
            if value.get("method").is_some() && value.get("id").is_none() {
                if self.version != protocol::VERSION_V1 {
                    return Err(Error::new(codes::TRANSPORT, "v0 peer sent a notification"));
                }
                let notification: Notification =
                    serde_json::from_value(value).map_err(transport)?;
                if notification.version != self.version {
                    return Err(Error::new(
                        codes::TRANSPORT,
                        "notification version mismatch",
                    ));
                }
                self.notifications.push(notification);
                continue;
            }
            let resp: Response = serde_json::from_value(value).map_err(transport)?;
            if resp.id != id {
                return Err(Error::new(codes::TRANSPORT, "response id mismatch"));
            }
            if resp.version != self.version {
                if let Outcome::Err { error } = resp.outcome {
                    if error.code == codes::VERSION_MISMATCH {
                        return Err(error.normalized());
                    }
                    return Err(Error::new(codes::TRANSPORT, "response version mismatch"));
                }
                return Err(Error::new(codes::TRANSPORT, "response version mismatch"));
            }
            return match resp.outcome {
                Outcome::Ok { result } => Ok(result),
                Outcome::Err { error } => Err(error.normalized()),
            };
        }
    }

    /// v0 `hello`. Use `hello_v1` on a v1 client.
    pub fn hello(&mut self) -> Result<Hello, Error> {
        if self.version != protocol::VERSION_V0 {
            return Err(Error::new(
                codes::VERSION_MISMATCH,
                "use hello_v1 on a v1 client",
            ));
        }
        decode(self.call("hello", json!({}))?)
    }

    /// Negotiate the v1 session. `params.limits` is what this client accepts;
    /// the result's `limits` is what the peer accepts.
    pub fn hello_v1(&mut self, params: HelloParams) -> Result<HelloV1Result, Error> {
        if self.version != protocol::VERSION_V1 {
            return Err(Error::new(
                codes::VERSION_MISMATCH,
                "hello_v1 needs a v1 client",
            ));
        }
        if params.limits.max_frame_bytes == 0 || params.limits.max_in_flight == 0 {
            return Err(Error::new(codes::INVALID_PARAMS, "limits must be positive"));
        }
        self.max_frame_bytes = params.limits.max_frame_bytes as usize;
        let params = serde_json::to_value(params).map_err(transport)?;
        let result: HelloV1Result = decode(self.call("hello", params)?)?;
        if result.protocol != protocol::VERSION_V1 {
            return Err(Error::new(
                codes::TRANSPORT,
                "peer selected an unexpected protocol version",
            ));
        }
        if result.limits.max_frame_bytes == 0 || result.limits.max_in_flight == 0 {
            return Err(Error::new(codes::TRANSPORT, "peer returned invalid limits"));
        }
        self.peer_max_frame_bytes = result.limits.max_frame_bytes as usize;
        let analysis =
            protocol::find_namespace(&result.namespaces, "analysis", protocol::VERSION_V1);
        self.paging = analysis
            .and_then(|namespace| namespace.features.get("paging"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.max_page_items = analysis
            .and_then(|namespace| namespace.features.get("max_page_items"))
            .and_then(Value::as_u64)
            .filter(|limit| *limit > 0)
            .unwrap_or(256);
        Ok(result)
    }

    fn paged<T: DeserializeOwned>(
        &mut self,
        method: &str,
        address: Option<u64>,
    ) -> Result<Vec<T>, Error> {
        if !self.paging {
            let params = match address {
                Some(address) => json!({"address": protocol::address(address)}),
                None => json!({}),
            };
            return decode(self.call(method, params)?);
        }
        let mut offset = 0u64;
        let mut limit = self.max_page_items;
        let mut items = Vec::new();
        loop {
            let mut params = json!({
                "method": method,
                "offset": offset,
                "limit": limit,
            });
            if let Some(address) = address {
                params["address"] = json!(protocol::address(address));
            }
            match self.call("analysis.page", params) {
                Ok(value) => {
                    let page: protocol::Page<T> = decode(value)?;
                    items.extend(page.items);
                    match page.next_offset {
                        Some(next) if next > offset => offset = next,
                        Some(_) => return Err(transport("pagination did not advance")),
                        None => break,
                    }
                }
                Err(error) if error.code == codes::RESOURCE_EXHAUSTED && limit > 1 => {
                    limit = (limit / 2).max(1);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(items)
    }

    pub fn functions(&mut self) -> Result<Vec<Function>, Error> {
        self.paged("functions.list", None)
    }

    pub fn info(&mut self) -> Result<BinaryInfo, Error> {
        decode(self.call("binary.info", json!({}))?)
    }

    pub fn sections(&mut self) -> Result<Vec<Section>, Error> {
        self.paged("sections.list", None)
    }

    pub fn imports(&mut self) -> Result<Vec<Symbol>, Error> {
        self.paged("imports.list", None)
    }

    pub fn exports(&mut self) -> Result<Vec<Symbol>, Error> {
        self.paged("exports.list", None)
    }

    pub fn strings(&mut self) -> Result<Vec<StringItem>, Error> {
        self.paged("strings.list", None)
    }

    pub fn read(&mut self, address: u64, size: usize) -> Result<Vec<u8>, Error> {
        const CHUNK: usize = 64 * 1024;
        if size <= CHUNK {
            return decode(self.call(
                "memory.read",
                json!({"address": protocol::address(address), "size": size}),
            )?);
        }
        let mut out = Vec::with_capacity(size);
        let mut done = 0usize;
        while done < size {
            let chunk = (size - done).min(CHUNK);
            let current = address.checked_add(done as u64).ok_or_else(|| {
                Error::new(codes::INVALID_PARAMS, "address overflows during read")
            })?;
            let bytes: Vec<u8> = decode(self.call(
                "memory.read",
                json!({"address": protocol::address(current), "size": chunk}),
            )?)?;
            if bytes.len() != chunk {
                return Err(Error::new(codes::UNMAPPED, "range is not wholly mapped"));
            }
            out.extend(bytes);
            done += chunk;
        }
        Ok(out)
    }

    pub fn disasm_function(&mut self, address: u64) -> Result<FunctionDisassembly, Error> {
        decode(self.call(
            "disasm.function",
            json!({"address": protocol::address(address)}),
        )?)
    }

    pub fn disasm_range(&mut self, address: u64, count: u64) -> Result<Vec<Instruction>, Error> {
        decode(self.call(
            "disasm.range",
            json!({"address": protocol::address(address), "count": count}),
        )?)
    }

    pub fn decompile(&mut self, address: u64) -> Result<Decompiled, Error> {
        decode(self.call(
            "decompile.function",
            json!({"address": protocol::address(address)}),
        )?)
    }

    pub fn xrefs_to(&mut self, address: u64) -> Result<Vec<Xref>, Error> {
        self.paged("xrefs.to", Some(address))
    }

    pub fn xrefs_from(&mut self, address: u64) -> Result<Vec<Xref>, Error> {
        self.paged("xrefs.from", Some(address))
    }

    pub fn edit_begin(&mut self, base_revision: Option<u64>) -> Result<EditBeginResult, Error> {
        let params = match base_revision {
            Some(revision) => json!({"base_revision": revision}),
            None => json!({}),
        };
        decode(self.call("edit.begin", params)?)
    }

    pub fn edit_set_name(
        &mut self,
        transaction: u64,
        address: u64,
        name: &str,
    ) -> Result<(), Error> {
        self.call(
            "edit.set_name",
            json!({
                "transaction": transaction,
                "address": protocol::address(address),
                "name": name,
            }),
        )?;
        Ok(())
    }

    pub fn edit_set_annotation(
        &mut self,
        transaction: u64,
        address: u64,
        text: &str,
    ) -> Result<(), Error> {
        self.call(
            "edit.set_annotation",
            json!({
                "transaction": transaction,
                "address": protocol::address(address),
                "text": text,
            }),
        )?;
        Ok(())
    }

    pub fn edit_set_type(
        &mut self,
        transaction: u64,
        address: u64,
        type_name: &str,
    ) -> Result<(), Error> {
        self.call(
            "edit.set_type",
            json!({
                "transaction": transaction,
                "address": protocol::address(address),
                "type_name": type_name,
            }),
        )?;
        Ok(())
    }

    pub fn edit_commit(&mut self, transaction: u64) -> Result<EditCommitResult, Error> {
        decode(self.call("edit.commit", json!({"transaction": transaction}))?)
    }

    pub fn edit_rollback(&mut self, transaction: u64) -> Result<(), Error> {
        self.call("edit.rollback", json!({"transaction": transaction}))?;
        Ok(())
    }

    pub fn edit_snapshot(&mut self) -> Result<EditSnapshot, Error> {
        decode(self.call("edit.snapshot", json!({}))?)
    }
}

/// Try v1; if the peer only speaks v0, reconnect once and negotiate v0.
pub fn negotiate<C, R, W>(
    mut connect: C,
    params: HelloParams,
) -> Result<(Client<R, W>, Negotiated), Error>
where
    C: FnMut() -> Result<(R, W), Error>,
    R: BufRead,
    W: Write,
{
    let (reader, writer) = connect()?;
    let mut client = Client::v1(reader, writer);
    match client.hello_v1(params) {
        Ok(hello) => Ok((client, Negotiated::V1(hello))),
        Err(error) if error.code == codes::VERSION_MISMATCH => {
            drop(client);
            let (reader, writer) = connect()?;
            let mut client = Client::new(reader, writer);
            let hello = client.hello()?;
            Ok((client, Negotiated::V0(hello)))
        }
        Err(error) => Err(error),
    }
}

fn read_frame<R: BufRead>(reader: &mut R, max: usize) -> Result<Option<String>, Error> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(transport)?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(available.len());
        if buf.len() + take > max {
            return Err(Error::new(
                codes::RESOURCE_EXHAUSTED,
                format!("frame exceeds {max} bytes"),
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            break;
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| Error::new(codes::TRANSPORT, "frame is not UTF-8"))
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    serde_json::from_value(value).map_err(transport)
}

fn transport(e: impl std::fmt::Display) -> Error {
    Error::new(codes::TRANSPORT, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Cursor;
    use std::rc::Rc;

    #[test]
    fn refuses_mismatched_id() {
        let response = Cursor::new(b"{\"version\":0,\"id\":9,\"result\":[]}\n");
        let mut c = Client::new(response, Vec::new());
        assert_eq!(c.functions().unwrap_err().code, "transport");
    }

    #[test]
    fn v1_hello_uses_the_v1_framing() {
        let response = Cursor::new(
            b"{\"version\":1,\"id\":0,\"result\":{\"protocol\":1,\"peer\":{\"name\":\"fixture\",\"version\":\"0.1.0\"},\"namespaces\":[{\"name\":\"analysis\",\"version\":1,\"methods\":[\"functions.list\"]}],\"capabilities\":[\"functions.list\"],\"limits\":{\"max_frame_bytes\":1048576,\"max_in_flight\":1}}}\n",
        );
        let mut writer = Vec::new();
        let mut client = Client::v1(response, &mut writer);
        let params = HelloParams::new(
            Peer {
                name: "test".into(),
                version: "0.1.0".into(),
            },
            vec![NamespaceRef {
                namespace: "analysis".into(),
                versions: vec![1],
            }],
        );
        let hello = client.hello_v1(params).unwrap();
        assert_eq!(hello.protocol, 1);
        assert_eq!(hello.capabilities, ["functions.list"]);
        let sent: Value = serde_json::from_slice(&writer).unwrap();
        assert_eq!(sent["version"], 1);
        assert_eq!(sent["method"], "hello");
    }

    #[test]
    fn notifications_before_a_response_are_queued() {
        let response = Cursor::new(
            b"{\"version\":1,\"method\":\"$/log\",\"params\":{\"level\":\"info\",\"message\":\"hi\"}}\n{\"version\":1,\"id\":0,\"result\":[]}\n",
        );
        let mut client = Client::v1(response, Vec::new());
        assert!(client.functions().unwrap().is_empty());
        assert_eq!(client.notifications().len(), 1);
        assert_eq!(client.notifications()[0].method, "$/log");
        assert_eq!(client.notifications()[0].version, 1);
        assert_eq!(client.notifications()[0].params["message"], "hi");
        assert!(client.take_notifications().len() == 1);
        assert!(client.notifications().is_empty());
    }

    #[test]
    fn unknown_error_codes_become_backend() {
        let response = Cursor::new(
            b"{\"version\":0,\"id\":0,\"error\":{\"code\":\"future\",\"message\":\"x\"}}\n",
        );
        let mut client = Client::new(response, Vec::new());
        let error = client.functions().unwrap_err();
        assert_eq!(error.code, "backend");
        assert_eq!(error.message, "x");
    }

    #[test]
    fn v1_hello_falls_back_to_v0_on_a_new_connection() {
        let connections = Rc::new(Cell::new(0));
        let connect = || {
            let n = connections.get();
            connections.set(n + 1);
            let responses: &'static [u8] = if n == 0 {
                b"{\"version\":0,\"id\":0,\"error\":{\"code\":\"version_mismatch\",\"message\":\"v0 only\"}}\n"
            } else {
                b"{\"version\":0,\"id\":0,\"result\":{\"backend\":\"fixture\",\"capabilities\":[\"functions.list\"]}}\n"
            };
            Ok((Cursor::new(responses), Vec::new()))
        };
        let params = HelloParams::new(
            Peer {
                name: "test".into(),
                version: "0.1.0".into(),
            },
            vec![NamespaceRef {
                namespace: "analysis".into(),
                versions: vec![1],
            }],
        );
        let (client, negotiated) = negotiate(connect, params).unwrap();
        assert_eq!(client.version(), 0);
        match &negotiated {
            Negotiated::V0(hello) => {
                assert_eq!(hello.backend, "fixture");
                assert_eq!(negotiated.capabilities(), ["functions.list"]);
            }
            Negotiated::V1(_) => panic!("expected v0 fallback"),
        }
        assert_eq!(connections.get(), 2);
    }
}
