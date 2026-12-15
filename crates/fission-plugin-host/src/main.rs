//! Read-only reference host. Production Fission integration is a later milestone.
//!
//! The `--binary` backend speaks Fission's published CLI contract; see
//! `fission.rs`. The `--fixture` backend serves a JSON file for reproducible
//! conformance tests and advertises only what the file provides.
use fission_plugin_host::fission::{self, backend_error, contract_data};
use fission_plugin_protocol::{
    address, negotiate_protocol, parse_address, BinaryInfo, Decompiled, Error, Function,
    FunctionDisassembly, HelloParams, HelloV1Result, Instruction, Limits, NamespaceInfo, Outcome,
    Peer, Request, Response, Section, StringItem, Symbol, Xref, DEFAULT_MAX_FRAME_BYTES,
    MAX_DISASM, MAX_FRAME_BYTES_CEILING, MAX_READ, VERSION_V0, VERSION_V1,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    cell::OnceCell,
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead, Write},
    process::Command,
};

#[derive(Deserialize)]
struct Fixture {
    functions: Vec<Function>,
    base: String,
    bytes: Vec<u8>,
    info: Option<BinaryInfo>,
    sections: Option<Vec<Section>>,
    imports: Option<Vec<Symbol>>,
    exports: Option<Vec<Symbol>>,
    strings: Option<Vec<StringItem>>,
    /// Every instruction of the image, in address order.
    instructions: Option<Vec<Instruction>>,
    decompiled: Option<Vec<Decompiled>>,
    xrefs: Option<Vec<Xref>>,
}

/// One analysis result per session: the binary does not change while the
/// host runs, and Fission re-derives each of these from scratch per call.
#[derive(Default)]
struct Cache {
    functions: OnceCell<Vec<Function>>,
    info: OnceCell<BinaryInfo>,
    sections: OnceCell<Vec<Section>>,
    imports: OnceCell<Vec<Symbol>>,
    exports: OnceCell<Vec<Symbol>>,
    strings: OnceCell<Vec<StringItem>>,
    xrefs: OnceCell<Vec<Xref>>,
}

enum Backend {
    Fixture(Fixture),
    Fission {
        cli: String,
        binary: String,
        cache: Cache,
    },
}

fn cached<T: Clone>(
    cell: &OnceCell<T>,
    compute: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if let Some(value) = cell.get() {
        return Ok(value.clone());
    }
    let value = compute()?;
    Ok(cell.get_or_init(|| value).clone())
}

fn missing(what: &str) -> Error {
    Error::new("unsupported", format!("this fixture has no {what}"))
}

fn not_found(addr: u64) -> Error {
    Error::new(
        "not_found",
        format!("no function contains {}", address(addr)),
    )
}

fn address_param(params: &Value) -> Result<u64, Error> {
    let text = params["address"]
        .as_str()
        .ok_or_else(|| Error::new("invalid_params", "expected an address"))?;
    parse_address(text)
}

fn sized_param(params: &Value, name: &str, max: u64) -> Result<u64, Error> {
    params[name]
        .as_u64()
        .filter(|n| *n <= max)
        .ok_or_else(|| Error::new("invalid_params", format!("expected {name} <= {max}")))
}

fn start(function: &Function) -> u64 {
    parse_address(&function.address).expect("function addresses are canonical")
}

/// The function whose extent holds `addr`. A function of unknown size (0)
/// holds only its entry.
fn containing(functions: &[Function], addr: u64) -> Option<&Function> {
    functions.iter().find(|f| {
        let s = start(f);
        addr >= s && addr - s < f.size.max(1)
    })
}

impl Backend {
    fn name(&self) -> &'static str {
        match self {
            Self::Fixture(_) => "fixture",
            Self::Fission { .. } => "fission-cli",
        }
    }

    fn run(&self, args: &[&str]) -> Result<Value, Error> {
        let Self::Fission { cli, binary, .. } = self else {
            unreachable!("CLI call on fixture backend")
        };
        let (command, rest) = args.split_first().expect("a command");
        let output = Command::new(cli)
            .args(["--contract", "v1", "--no-db", command, binary.as_str()])
            .args(rest)
            .arg("--json")
            .output()
            .map_err(|e| backend_error(e.to_string()))?;
        let envelope: Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| backend_error(format!("Fission CLI output is not JSON: {e}")))?;
        contract_data(envelope)
    }

    fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = vec!["functions.list", "memory.read"];
        let all = [
            "binary.info",
            "sections.list",
            "imports.list",
            "exports.list",
            "strings.list",
            "disasm.function",
            "disasm.range",
            "decompile.function",
            "xrefs.to",
            "xrefs.from",
        ];
        match self {
            Self::Fission { .. } => caps.extend(all),
            Self::Fixture(f) => {
                let has = [
                    f.info.is_some(),
                    f.sections.is_some(),
                    f.imports.is_some(),
                    f.exports.is_some(),
                    f.strings.is_some(),
                    f.instructions.is_some(),
                    f.instructions.is_some(),
                    f.decompiled.is_some(),
                    f.xrefs.is_some(),
                    f.xrefs.is_some(),
                ];
                caps.extend(
                    all.iter()
                        .zip(has)
                        .filter(|(_, has)| *has)
                        .map(|(cap, _)| *cap),
                );
            }
        }
        caps
    }

    fn functions(&self) -> Result<Vec<Function>, Error> {
        match self {
            Self::Fixture(f) => Ok(f.functions.clone()),
            Self::Fission { cache, .. } => cached(&cache.functions, || {
                fission::parse_functions(self.run(&["list"])?)
            }),
        }
    }

    fn read(&self, addr: u64, size: usize) -> Result<Vec<u8>, Error> {
        match self {
            Self::Fixture(f) => {
                let base = parse_address(&f.base)?;
                let unmapped = || Error::new("unmapped", "range is not wholly mapped");
                let offset = addr
                    .checked_sub(base)
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(unmapped)?;
                let end = offset.checked_add(size).ok_or_else(unmapped)?;
                Ok(f.bytes.get(offset..end).ok_or_else(unmapped)?.to_vec())
            }
            Self::Fission { .. } => {
                if size == 0 {
                    return Ok(Vec::new());
                }
                let (addr_text, count) = (address(addr), size.to_string());
                fission::parse_read(
                    self.run(&["hex", "--addr", &addr_text, "--count", &count])?,
                    addr,
                    size,
                )
            }
        }
    }

    fn info(&self) -> Result<BinaryInfo, Error> {
        match self {
            Self::Fixture(f) => f.info.clone().ok_or_else(|| missing("info")),
            Self::Fission { cache, .. } => {
                cached(&cache.info, || fission::parse_info(self.run(&["info"])?))
            }
        }
    }

    fn sections(&self) -> Result<Vec<Section>, Error> {
        match self {
            Self::Fixture(f) => f.sections.clone().ok_or_else(|| missing("sections")),
            Self::Fission { cache, .. } => cached(&cache.sections, || {
                fission::parse_sections(self.run(&["info", "--sections"])?)
            }),
        }
    }

    fn imports(&self) -> Result<Vec<Symbol>, Error> {
        match self {
            Self::Fixture(f) => f.imports.clone().ok_or_else(|| missing("imports")),
            Self::Fission { cache, .. } => cached(&cache.imports, || {
                fission::parse_symbols(self.run(&["info", "--imports"])?)
            }),
        }
    }

    fn exports(&self) -> Result<Vec<Symbol>, Error> {
        match self {
            Self::Fixture(f) => f.exports.clone().ok_or_else(|| missing("exports")),
            Self::Fission { cache, .. } => cached(&cache.exports, || {
                fission::parse_symbols(self.run(&["info", "--exports"])?)
            }),
        }
    }

    fn strings(&self) -> Result<Vec<StringItem>, Error> {
        match self {
            Self::Fixture(f) => f.strings.clone().ok_or_else(|| missing("strings")),
            Self::Fission { cache, .. } => cached(&cache.strings, || {
                fission::parse_strings(self.run(&["strings"])?)
            }),
        }
    }

    fn xrefs(&self) -> Result<Vec<Xref>, Error> {
        match self {
            Self::Fixture(f) => f.xrefs.clone().ok_or_else(|| missing("xrefs")),
            Self::Fission { cache, .. } => {
                cached(&cache.xrefs, || fission::parse_xrefs(self.run(&["xrefs"])?))
            }
        }
    }

    /// The function holding `addr`, by this session's function list. Both
    /// backends resolve through it, so "no function here" is `not_found`
    /// and never a backend-specific failure.
    fn function_at(&self, addr: u64) -> Result<Function, Error> {
        containing(&self.functions()?, addr)
            .cloned()
            .ok_or_else(|| not_found(addr))
    }

    fn disasm_function(&self, addr: u64) -> Result<FunctionDisassembly, Error> {
        let function = self.function_at(addr)?;
        match self {
            Self::Fixture(f) => {
                let all = f
                    .instructions
                    .as_ref()
                    .ok_or_else(|| missing("instructions"))?;
                let begin = start(&function);
                let instructions = all
                    .iter()
                    .filter(|i| {
                        let a = parse_address(&i.address).expect("canonical");
                        a >= begin && a - begin < function.size.max(1)
                    })
                    .cloned()
                    .collect();
                Ok(FunctionDisassembly {
                    function,
                    instructions,
                })
            }
            Self::Fission { .. } => {
                let entry = function.address.clone();
                let (chosen, instructions) = fission::parse_disasm_function(self.run(&[
                    "disasm",
                    "--function",
                    "--addr",
                    &entry,
                ])?)?;
                if chosen != entry {
                    return Err(backend_error(format!(
                        "disasm chose the function at {chosen}, the function list puts {} at {entry}",
                        address(addr)
                    )));
                }
                // A function of unknown size (0) lists up to where Fission's
                // linear walk stopped; that listing is Fission's, not a guess.
                Ok(FunctionDisassembly {
                    function,
                    instructions,
                })
            }
        }
    }

    fn disasm_range(&self, addr: u64, count: u64) -> Result<Vec<Instruction>, Error> {
        if count == 0 {
            return Ok(Vec::new());
        }
        match self {
            Self::Fixture(f) => {
                let all = f
                    .instructions
                    .as_ref()
                    .ok_or_else(|| missing("instructions"))?;
                let first = all
                    .iter()
                    .position(|i| i.address == address(addr))
                    .ok_or_else(|| {
                        Error::new(
                            "not_found",
                            format!("no instruction starts at {}", address(addr)),
                        )
                    })?;
                Ok(all[first..].iter().take(count as usize).cloned().collect())
            }
            Self::Fission { .. } => {
                let rows = fission::parse_disasm_range(self.run(&[
                    "disasm",
                    "--addr",
                    &address(addr),
                    "-n",
                    &count.to_string(),
                ])?)?;
                if rows.first().map(|i| i.address.as_str()) != Some(address(addr).as_str()) {
                    return Err(backend_error(
                        "disasm did not start at the requested address",
                    ));
                }
                Ok(rows)
            }
        }
    }

    fn decompile(&self, addr: u64) -> Result<Decompiled, Error> {
        let function = self.function_at(addr)?;
        let code = match self {
            Self::Fixture(f) => f
                .decompiled
                .as_ref()
                .ok_or_else(|| missing("decompiled code"))?
                .iter()
                .find(|d| d.address == function.address)
                .cloned()
                .ok_or_else(|| {
                    Error::new(
                        "analysis_failed",
                        "the fixture has no code for this function",
                    )
                })?,
            Self::Fission { .. } => {
                fission::parse_decompiled(self.run(&["decomp", "--addr", &function.address])?)?
            }
        };
        if code.address != function.address {
            return Err(backend_error(format!(
                "decomp answered for {}, the function list puts {} at {}",
                code.address,
                address(addr),
                function.address
            )));
        }
        Ok(code)
    }

    fn capabilities_v1(&self) -> Vec<&'static str> {
        let mut caps = self.capabilities();
        caps.push("analysis.page");
        caps
    }

    fn filtered_xrefs(&self, method: &str, addr: u64) -> Result<Vec<Xref>, Error> {
        let target = address(addr);
        Ok(self
            .xrefs()?
            .into_iter()
            .filter(|x| {
                if method == "xrefs.to" {
                    x.to.as_ref() == Some(&target)
                } else {
                    x.from == target
                }
            })
            .collect())
    }

    fn analysis_page(&self, params: &Value) -> Result<Value, Error> {
        let method = params["method"]
            .as_str()
            .ok_or_else(|| Error::new("invalid_params", "expected a pageable method name"))?;
        let offset = match params.get("offset") {
            None | Some(Value::Null) => 0,
            Some(value) => value
                .as_u64()
                .ok_or_else(|| Error::new("invalid_params", "expected nonnegative offset"))?,
        };
        let limit = match params.get("limit") {
            None | Some(Value::Null) => PAGE_MAX_ITEMS,
            Some(value) => value
                .as_u64()
                .filter(|n| (1..=PAGE_MAX_ITEMS).contains(n))
                .ok_or_else(|| {
                    Error::new(
                        "invalid_params",
                        format!("expected limit between 1 and {PAGE_MAX_ITEMS}"),
                    )
                })?,
        };
        let rows = match method {
            "functions.list" => json!(self.functions()?),
            "sections.list" => json!(self.sections()?),
            "imports.list" => json!(self.imports()?),
            "exports.list" => json!(self.exports()?),
            "strings.list" => json!(self.strings()?),
            "xrefs.to" | "xrefs.from" => {
                let addr = address_param(params)?;
                json!(self.filtered_xrefs(method, addr)?)
            }
            other => {
                return Err(Error::new(
                    "invalid_params",
                    format!("{other} is not pageable"),
                ));
            }
        };
        if !matches!(method, "xrefs.to" | "xrefs.from")
            && params.get("address").is_some_and(|value| !value.is_null())
        {
            return Err(Error::new(
                "invalid_params",
                "address is only valid for xrefs.to and xrefs.from",
            ));
        }
        page(rows, offset, limit)
    }

    fn dispatch_v1(&self, method: &str, params: &Value) -> Result<Value, Error> {
        if method == "analysis.page" {
            self.analysis_page(params)
        } else {
            self.dispatch(method, params)
        }
    }

    fn dispatch(&self, method: &str, params: &Value) -> Result<Value, Error> {
        if method != "hello" && !self.capabilities().contains(&method) {
            return Err(Error::new(
                "unsupported",
                format!("unknown or unavailable method {method}"),
            ));
        }
        match method {
            "hello" => Ok(json!({"backend": self.name(), "capabilities": self.capabilities()})),
            "functions.list" => Ok(json!(self.functions()?)),
            "memory.read" => {
                let addr = address_param(params)?;
                let size = sized_param(params, "size", MAX_READ as u64)? as usize;
                Ok(json!(self.read(addr, size)?))
            }
            "binary.info" => Ok(json!(self.info()?)),
            "sections.list" => Ok(json!(self.sections()?)),
            "imports.list" => Ok(json!(self.imports()?)),
            "exports.list" => Ok(json!(self.exports()?)),
            "strings.list" => Ok(json!(self.strings()?)),
            "disasm.function" => Ok(json!(self.disasm_function(address_param(params)?)?)),
            "disasm.range" => {
                let addr = address_param(params)?;
                Ok(json!(self.disasm_range(
                    addr,
                    sized_param(params, "count", MAX_DISASM)?
                )?))
            }
            "decompile.function" => Ok(json!(self.decompile(address_param(params)?)?)),
            "xrefs.to" | "xrefs.from" => {
                let rows = self.filtered_xrefs(method, address_param(params)?)?;
                Ok(json!(rows))
            }
            _ => unreachable!("capabilities() lists only handled methods"),
        }
    }
}

const ANALYSIS_NAMESPACE: &str = "analysis";
const PAGE_MAX_ITEMS: u64 = 256;

fn page(rows: Value, offset: u64, limit: u64) -> Result<Value, Error> {
    let rows = rows
        .as_array()
        .ok_or_else(|| backend_error("page source is not an array"))?;
    let total = rows.len();
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(total);
    let end = start.saturating_add(limit as usize).min(total);
    let next = if end < total { Some(end as u64) } else { None };
    Ok(json!({
        "items": rows[start..end],
        "next_offset": next,
    }))
}

fn allowed_params(method: &str) -> Option<&'static [&'static str]> {
    Some(match method {
        "functions.list" | "binary.info" | "sections.list" | "imports.list" | "exports.list"
        | "strings.list" => &[],
        "memory.read" => &["address", "size"],
        "disasm.function" | "decompile.function" | "xrefs.to" | "xrefs.from" => &["address"],
        "disasm.range" => &["address", "count"],
        "analysis.page" => &["method", "offset", "limit", "address"],
        "$/shutdown" => &[],
        _ => return None,
    })
}

fn check_params(params: &Value, allowed: &[&str]) -> Result<(), Error> {
    match params {
        Value::Null => Ok(()),
        Value::Object(map) => {
            if let Some(unknown) = map.keys().find(|key| !allowed.contains(&key.as_str())) {
                return Err(Error::new(
                    "invalid_params",
                    format!("unknown parameter {unknown}"),
                ));
            }
            Ok(())
        }
        _ => Err(Error::new("invalid_params", "params must be an object")),
    }
}

fn v1_hello(backend: &Backend, params: &HelloParams) -> Result<HelloV1Result, Error> {
    if params.limits.max_frame_bytes == 0 || params.limits.max_in_flight == 0 {
        return Err(Error::new("invalid_params", "limits must be positive"));
    }
    let protocol = negotiate_protocol(&params.protocol, VERSION_V1, VERSION_V1)?;
    let capabilities: Vec<String> = backend
        .capabilities_v1()
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut features = BTreeMap::new();
    features.insert("paging".into(), json!(true));
    features.insert("max_page_items".into(), json!(PAGE_MAX_ITEMS));
    Ok(HelloV1Result {
        protocol,
        peer: Peer {
            name: backend.name().into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        namespaces: vec![NamespaceInfo {
            name: ANALYSIS_NAMESPACE.into(),
            version: VERSION_V1,
            methods: capabilities.clone(),
            notifications: Vec::new(),
            features,
        }],
        capabilities,
        limits: Limits::default(),
    })
}

#[derive(Default)]
struct Session {
    protocol: Option<u32>,
    hello_done: bool,
    max_frame_bytes: usize,
    peer_max_frame_bytes: usize,
}

enum Flow {
    Continue,
    Close,
}

impl Session {
    fn new() -> Self {
        Self {
            protocol: None,
            hello_done: false,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES as usize,
            peer_max_frame_bytes: MAX_FRAME_BYTES_CEILING as usize,
        }
    }

    fn send(
        &self,
        out: &mut impl Write,
        version: u32,
        id: u64,
        outcome: Outcome,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut frame = serde_json::to_vec(&Response {
            version,
            id,
            outcome,
        })?;
        if frame.len() > self.peer_max_frame_bytes {
            let error = Error::new(
                "resource_exhausted",
                format!(
                    "response exceeds peer max_frame_bytes {}",
                    self.peer_max_frame_bytes
                ),
            );
            frame = serde_json::to_vec(&Response {
                version,
                id,
                outcome: Outcome::Err { error },
            })?;
        }
        frame.push(b'\n');
        out.write_all(&frame)?;
        out.flush()?;
        Ok(())
    }

    fn respond(
        &self,
        out: &mut impl Write,
        version: u32,
        id: u64,
        result: Result<Value, Error>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let outcome = match result {
            Ok(result) => Outcome::Ok { result },
            Err(error) => Outcome::Err { error },
        };
        self.send(out, version, id, outcome)
    }

    fn handle_v1_request(
        &mut self,
        backend: &Backend,
        out: &mut impl Write,
        req: &Request,
    ) -> Result<Flow, Box<dyn std::error::Error>> {
        if !self.hello_done {
            if req.version != VERSION_V1 {
                self.respond(
                    out,
                    VERSION_V1,
                    req.id,
                    Err(Error::new("invalid_params", "expected hello")),
                )?;
                return Ok(Flow::Close);
            }
            if req.method != "hello" {
                self.respond(
                    out,
                    VERSION_V1,
                    req.id,
                    Err(Error::new("invalid_params", "v1 sessions start with hello")),
                )?;
                return Ok(Flow::Close);
            }
            let params = match serde_json::from_value::<HelloParams>(req.params.clone()) {
                Ok(params) => params,
                Err(error) => {
                    let error =
                        Error::new("invalid_params", format!("invalid hello params: {error}"));
                    self.respond(out, VERSION_V1, req.id, Err(error))?;
                    return Ok(Flow::Close);
                }
            };
            match v1_hello(backend, &params) {
                Ok(hello) => {
                    self.hello_done = true;
                    // The peer's advertised limit is what it accepts from us;
                    // our own limits go back in the hello result.
                    self.peer_max_frame_bytes = params.limits.max_frame_bytes as usize;
                    self.respond(out, VERSION_V1, req.id, Ok(json!(hello)))?;
                    return Ok(Flow::Continue);
                }
                Err(error) => {
                    self.respond(out, VERSION_V1, req.id, Err(error))?;
                    return Ok(Flow::Close);
                }
            }
        }
        if req.version != VERSION_V1 {
            self.respond(
                out,
                VERSION_V1,
                req.id,
                Err(Error::new("version_mismatch", "session is protocol v1")),
            )?;
            return Ok(Flow::Continue);
        }
        if req.method == "hello" {
            self.respond(
                out,
                VERSION_V1,
                req.id,
                Err(Error::new("bad_state", "hello already completed")),
            )?;
            return Ok(Flow::Continue);
        }
        if req.method == "$/shutdown" {
            if let Err(error) = check_params(&req.params, &[]) {
                self.respond(out, VERSION_V1, req.id, Err(error))?;
                return Ok(Flow::Continue);
            }
            self.respond(out, VERSION_V1, req.id, Ok(json!({})))?;
            return Ok(Flow::Close);
        }
        let result = match allowed_params(&req.method) {
            Some(allowed) => check_params(&req.params, allowed)
                .and_then(|_| backend.dispatch_v1(&req.method, &req.params)),
            None => Err(Error::new(
                "unsupported",
                format!("unknown method {}", req.method),
            )),
        };
        self.respond(out, VERSION_V1, req.id, result)?;
        Ok(Flow::Continue)
    }

    fn handle(
        &mut self,
        backend: &Backend,
        out: &mut impl Write,
        value: Value,
    ) -> Result<Flow, Box<dyn std::error::Error>> {
        if value
            .get("method")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            eprintln!("fission-plugin-host: message has no method");
            return Ok(Flow::Close);
        }
        if value.get("id").is_none() {
            if self.protocol != Some(VERSION_V1) {
                eprintln!("fission-plugin-host: notifications need a v1 session");
                return Ok(Flow::Close);
            }
            let version = value.get("version").and_then(Value::as_u64);
            if version != Some(VERSION_V1 as u64) {
                eprintln!("fission-plugin-host: notification version mismatch");
                return Ok(Flow::Close);
            }
            // $/cancel is best effort and this synchronous host finishes its
            // current call before reading notifications. $/log and
            // $/progress from a peer are accepted and ignored.
            return Ok(Flow::Continue);
        }
        let req = match serde_json::from_value::<Request>(value) {
            Ok(req) => req,
            Err(error) => {
                eprintln!("fission-plugin-host: malformed request: {error}");
                return Ok(Flow::Close);
            }
        };
        match self.protocol {
            None => {
                if req.version == VERSION_V0 {
                    self.protocol = Some(VERSION_V0);
                    let result = backend.dispatch(&req.method, &req.params);
                    self.respond(out, VERSION_V0, req.id, result)?;
                    Ok(Flow::Continue)
                } else if req.version == VERSION_V1 {
                    self.protocol = Some(VERSION_V1);
                    self.handle_v1_request(backend, out, &req)
                } else {
                    self.respond(
                        out,
                        VERSION_V0,
                        req.id,
                        Err(Error::new(
                            "version_mismatch",
                            "supported protocols are 0 and 1",
                        )),
                    )?;
                    Ok(Flow::Continue)
                }
            }
            Some(VERSION_V0) => {
                if req.version != VERSION_V0 {
                    self.respond(
                        out,
                        VERSION_V0,
                        req.id,
                        Err(Error::new("version_mismatch", "session is protocol v0")),
                    )?;
                    return Ok(Flow::Continue);
                }
                let result = backend.dispatch(&req.method, &req.params);
                self.respond(out, VERSION_V0, req.id, result)?;
                Ok(Flow::Continue)
            }
            Some(VERSION_V1) => self.handle_v1_request(backend, out, &req),
            Some(_) => unreachable!("only v0 and v1 sessions are created"),
        }
    }
}

fn read_frame<R: BufRead>(reader: &mut R, max: usize) -> Result<Option<String>, Error> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| Error::new("transport", e.to_string()))?;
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
                "resource_exhausted",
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
        .map_err(|_| Error::new("transport", "frame is not UTF-8"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let backend = match args.as_slice() {
        [flag, path] if flag == "--fixture" => {
            let mut fixture: Fixture = serde_json::from_str(&fs::read_to_string(path)?)?;
            // A blank name is generated whether or not the file says so.
            for function in &mut fixture.functions {
                function.name_is_generic |= function.name.trim().is_empty();
            }
            Backend::Fixture(fixture)
        }
        [flag, binary] if flag == "--binary" => Backend::Fission {
            cli: env::var("FISSION_CLI").unwrap_or_else(|_| "fission_cli".into()),
            binary: binary.clone(),
            cache: Cache::default(),
        },
        _ => return Err("usage: fission-plugin-host (--fixture FILE | --binary FILE)".into()),
    };
    let mut out = io::stdout().lock();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut session = Session::new();
    loop {
        let line = match read_frame(&mut input, MAX_FRAME_BYTES_CEILING as usize) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) => {
                eprintln!("fission-plugin-host: {}", error.message);
                break;
            }
        };
        if line.len() > session.max_frame_bytes {
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                let id = value.get("id").and_then(Value::as_u64);
                let version = session.protocol.unwrap_or_else(|| {
                    if value.get("version").and_then(Value::as_u64) == Some(VERSION_V1 as u64) {
                        VERSION_V1
                    } else {
                        VERSION_V0
                    }
                });
                if let Some(id) = id {
                    session.respond(
                        &mut out,
                        version,
                        id,
                        Err(Error::new(
                            "resource_exhausted",
                            format!("frame exceeds {} bytes", session.max_frame_bytes),
                        )),
                    )?;
                }
            }
            break;
        }
        let value: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("fission-plugin-host: malformed JSON frame: {error}");
                break;
            }
        };
        match session.handle(&backend, &mut out, value)? {
            Flow::Continue => {}
            Flow::Close => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(address: &str, size: u64) -> Function {
        Function::new(address.into(), String::new(), size)
    }

    #[test]
    fn containment_uses_the_extent_and_an_unknown_size_holds_only_the_entry() {
        let functions = [function("0x1000", 0x10), function("0x2000", 0)];
        assert_eq!(
            containing(&functions, 0x100f).map(|f| f.address.as_str()),
            Some("0x1000")
        );
        assert!(containing(&functions, 0x1010).is_none());
        assert_eq!(
            containing(&functions, 0x2000).map(|f| f.address.as_str()),
            Some("0x2000")
        );
        assert!(containing(&functions, 0x2001).is_none());
        assert!(containing(&[function("0xffffffffffffffff", 2)], 0).is_none());
    }
}
