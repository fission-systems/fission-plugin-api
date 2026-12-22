//! Read-only reference host. Production Fission integration is a later milestone.
//!
//! The `--binary` backend speaks Fission's published CLI contract; see
//! `fission.rs`. The `--fixture` backend serves a JSON file for reproducible
//! conformance tests and advertises only what the file provides.
use fission_plugin_host::fission::{self, backend_error, contract_data};
use fission_plugin_protocol::{
    address, negotiate_protocol, parse_address, BinaryInfo, Decompiled, EditBeginParams,
    EditBeginResult, EditCommitResult, EditSetAnnotationParams, EditSetNameParams,
    EditSetTypeParams, EditSnapshot, EditTransactionParams, Error, Function, FunctionDisassembly,
    HelloParams, HelloV1Result, Instruction, Limits, NamespaceInfo, Outcome, Peer, Request,
    Response, Section, StringItem, Symbol, Xref, DEFAULT_MAX_FRAME_BYTES, EDIT_NAMESPACE,
    MAX_DISASM, MAX_FRAME_BYTES_CEILING, MAX_READ, VERSION_V0, VERSION_V1,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    cell::{OnceCell, RefCell},
    collections::{BTreeMap, HashMap},
    env, fs,
    io::{self, BufRead, Write},
    process::Command,
    sync::Arc,
};

#[derive(Deserialize)]
struct RawFixture {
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

struct Fixture {
    functions: RefCell<Arc<Vec<Function>>>,
    base: String,
    bytes: Vec<u8>,
    info: Option<BinaryInfo>,
    sections: Option<Arc<Vec<Section>>>,
    imports: Option<Arc<Vec<Symbol>>>,
    exports: Option<Arc<Vec<Symbol>>>,
    strings: Option<Arc<Vec<StringItem>>>,
    instructions: Option<Arc<Vec<Instruction>>>,
    decompiled: Option<Arc<Vec<Decompiled>>>,
    xrefs: Option<Arc<Vec<Xref>>>,
    function_index: RefCell<Arc<FunctionIndex>>,
    xref_index: Option<Arc<XrefIndex>>,
    edits: RefCell<EditState>,
}

impl Fixture {
    fn from_raw(mut raw: RawFixture) -> Self {
        // A blank name is generated whether or not the file says so.
        for function in &mut raw.functions {
            function.name_is_generic |= function.name.trim().is_empty();
        }
        let functions = Arc::new(raw.functions);
        let function_index = Arc::new(FunctionIndex::new(Arc::clone(&functions)));
        let xrefs = raw.xrefs.map(Arc::new);
        let xref_index = xrefs
            .as_ref()
            .map(|rows| Arc::new(XrefIndex::new(Arc::clone(rows))));
        Self {
            functions: RefCell::new(functions),
            base: raw.base,
            bytes: raw.bytes,
            info: raw.info,
            sections: raw.sections.map(Arc::new),
            imports: raw.imports.map(Arc::new),
            exports: raw.exports.map(Arc::new),
            strings: raw.strings.map(Arc::new),
            instructions: raw.instructions.map(Arc::new),
            decompiled: raw.decompiled.map(Arc::new),
            xrefs,
            function_index: RefCell::new(function_index),
            xref_index,
            edits: RefCell::new(EditState::default()),
        }
    }
}

#[derive(Default)]
struct Transaction {
    base_revision: u64,
    names: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    types: BTreeMap<String, String>,
    changes: u64,
}

#[derive(Default)]
struct EditState {
    revision: u64,
    next_transaction: u64,
    transactions: HashMap<u64, Transaction>,
    names: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
    types: BTreeMap<String, String>,
}

impl EditState {
    fn begin(&mut self, base_revision: Option<u64>) -> Result<EditBeginResult, Error> {
        if let Some(base) = base_revision {
            if base != self.revision {
                return Err(Error::new(
                    "bad_state",
                    format!(
                        "base revision {base} does not match current revision {}",
                        self.revision
                    ),
                ));
            }
        }
        self.next_transaction = self
            .next_transaction
            .checked_add(1)
            .ok_or_else(|| Error::new("bad_state", "transaction id exhausted"))?;
        let transaction = self.next_transaction;
        self.transactions.insert(
            transaction,
            Transaction {
                base_revision: self.revision,
                ..Transaction::default()
            },
        );
        Ok(EditBeginResult {
            transaction,
            base_revision: self.revision,
        })
    }

    fn stage(
        &mut self,
        transaction: u64,
        update: impl FnOnce(&mut Transaction) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let revision = self.revision;
        let tx = self
            .transactions
            .get_mut(&transaction)
            .ok_or_else(|| Error::new("bad_state", format!("unknown transaction {transaction}")))?;
        if tx.base_revision != revision {
            return Err(Error::new(
                "bad_state",
                format!(
                    "transaction base revision {} does not match current revision {revision}",
                    tx.base_revision
                ),
            ));
        }
        update(tx)?;
        tx.changes = tx.changes.saturating_add(1);
        Ok(())
    }

    fn commit(&mut self, transaction: u64) -> Result<EditCommitResult, Error> {
        let revision = self.revision;
        let base_revision = self
            .transactions
            .get(&transaction)
            .ok_or_else(|| Error::new("bad_state", format!("unknown transaction {transaction}")))?
            .base_revision;
        if base_revision != revision {
            return Err(Error::new(
                "bad_state",
                format!(
                    "transaction base revision {base_revision} does not match current revision {revision}"
                ),
            ));
        }
        let tx = self
            .transactions
            .remove(&transaction)
            .expect("transaction exists");
        let changes = tx.changes;
        self.names.extend(tx.names);
        self.annotations.extend(tx.annotations);
        self.types.extend(tx.types);
        self.revision = revision
            .checked_add(1)
            .ok_or_else(|| Error::new("bad_state", "revision exhausted"))?;
        Ok(EditCommitResult {
            revision: self.revision,
            changes,
        })
    }

    fn rollback(&mut self, transaction: u64) -> Result<(), Error> {
        if self.transactions.remove(&transaction).is_none() {
            return Err(Error::new(
                "bad_state",
                format!("unknown transaction {transaction}"),
            ));
        }
        Ok(())
    }

    fn snapshot(&self) -> EditSnapshot {
        EditSnapshot {
            revision: self.revision,
            names: self.names.clone(),
            annotations: self.annotations.clone(),
            types: self.types.clone(),
        }
    }
}

/// One analysis result per session: the binary does not change while the
/// host runs, and Fission re-derives each of these from scratch per call.
/// Shared buffers and lazy indexes keep repeated API calls clone-free.
#[derive(Default)]
struct Cache {
    functions: OnceCell<Arc<Vec<Function>>>,
    function_index: OnceCell<Arc<FunctionIndex>>,
    info: OnceCell<BinaryInfo>,
    sections: OnceCell<Arc<Vec<Section>>>,
    imports: OnceCell<Arc<Vec<Symbol>>>,
    exports: OnceCell<Arc<Vec<Symbol>>>,
    strings: OnceCell<Arc<Vec<StringItem>>>,
    xrefs: OnceCell<Arc<Vec<Xref>>>,
    xref_index: OnceCell<Arc<XrefIndex>>,
    disasm_functions: RefCell<HashMap<String, (String, Vec<Instruction>)>>,
    disasm_ranges: RefCell<HashMap<(u64, u64), Vec<Instruction>>>,
    decompiled: RefCell<HashMap<String, Decompiled>>,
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

fn cached_arc<T>(
    cell: &OnceCell<Arc<T>>,
    compute: impl FnOnce() -> Result<T, Error>,
) -> Result<Arc<T>, Error> {
    if let Some(value) = cell.get() {
        return Ok(Arc::clone(value));
    }
    let value = Arc::new(compute()?);
    Ok(Arc::clone(cell.get_or_init(|| value)))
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

fn to_json<T: Serialize + ?Sized>(value: &T) -> Result<Value, Error> {
    serde_json::to_value(value).map_err(|e| backend_error(e.to_string()))
}

struct FunctionEntry {
    index: usize,
    start: u64,
    end: u128,
    prefix_max_end: u128,
}

/// Sorted interval index over functions. Unknown-size functions (0) hold only
/// their entry, matching the original linear containment rule.
struct FunctionIndex {
    functions: Arc<Vec<Function>>,
    entries: Vec<FunctionEntry>,
}

impl FunctionIndex {
    fn new(functions: Arc<Vec<Function>>) -> Self {
        let mut entries: Vec<FunctionEntry> = functions
            .iter()
            .enumerate()
            .map(|(index, function)| {
                let start = start(function);
                let end = start as u128 + function.size.max(1) as u128;
                FunctionEntry {
                    index,
                    start,
                    end,
                    prefix_max_end: end,
                }
            })
            .collect();
        entries.sort_by_key(|entry| (entry.start, entry.index));
        let mut max_end = 0u128;
        for entry in &mut entries {
            max_end = max_end.max(entry.end);
            entry.prefix_max_end = max_end;
        }
        Self { functions, entries }
    }

    fn containing(&self, addr: u64) -> Option<&Function> {
        let addr = addr as u128;
        let mut position = self.entries.partition_point(|e| e.start as u128 <= addr);
        let mut best: Option<usize> = None;
        while position > 0 {
            position -= 1;
            let entry = &self.entries[position];
            if entry.prefix_max_end <= addr {
                break;
            }
            if (entry.start as u128) <= addr
                && addr < entry.end
                && best.is_none_or(|index| entry.index < index)
            {
                best = Some(entry.index);
            }
        }
        best.map(|index| &self.functions[index])
    }
}

/// Reverse index for the canonical xref table: lookup touches only the rows
/// with the requested source or target instead of scanning the whole list.
struct XrefIndex {
    rows: Arc<Vec<Xref>>,
    from: HashMap<String, Vec<usize>>,
    to: HashMap<String, Vec<usize>>,
}

impl XrefIndex {
    fn new(rows: Arc<Vec<Xref>>) -> Self {
        let mut from: HashMap<String, Vec<usize>> = HashMap::new();
        let mut to: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, row) in rows.iter().enumerate() {
            from.entry(row.from.clone()).or_default().push(index);
            if let Some(target) = &row.to {
                to.entry(target.clone()).or_default().push(index);
            }
        }
        Self { rows, from, to }
    }

    fn lookup(&self, method: &str, addr: u64) -> Vec<Xref> {
        let key = address(addr);
        let indices = if method == "xrefs.to" {
            self.to.get(&key)
        } else {
            self.from.get(&key)
        };
        indices
            .map(|ids| ids.iter().map(|&index| self.rows[index].clone()).collect())
            .unwrap_or_default()
    }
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

    fn functions(&self) -> Result<Arc<Vec<Function>>, Error> {
        match self {
            Self::Fixture(f) => Ok(Arc::clone(&f.functions.borrow())),
            Self::Fission { cache, .. } => cached_arc(&cache.functions, || {
                fission::parse_functions(self.run(&["list"])?)
            }),
        }
    }

    fn function_index(&self) -> Result<Arc<FunctionIndex>, Error> {
        match self {
            Self::Fixture(f) => Ok(Arc::clone(&f.function_index.borrow())),
            Self::Fission { cache, .. } => {
                if let Some(index) = cache.function_index.get() {
                    return Ok(Arc::clone(index));
                }
                let index = Arc::new(FunctionIndex::new(self.functions()?));
                Ok(Arc::clone(cache.function_index.get_or_init(|| index)))
            }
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

    fn sections(&self) -> Result<Arc<Vec<Section>>, Error> {
        match self {
            Self::Fixture(f) => f
                .sections
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| missing("sections")),
            Self::Fission { cache, .. } => cached_arc(&cache.sections, || {
                fission::parse_sections(self.run(&["info", "--sections"])?)
            }),
        }
    }

    fn imports(&self) -> Result<Arc<Vec<Symbol>>, Error> {
        match self {
            Self::Fixture(f) => f
                .imports
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| missing("imports")),
            Self::Fission { cache, .. } => cached_arc(&cache.imports, || {
                fission::parse_symbols(self.run(&["info", "--imports"])?)
            }),
        }
    }

    fn exports(&self) -> Result<Arc<Vec<Symbol>>, Error> {
        match self {
            Self::Fixture(f) => f
                .exports
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| missing("exports")),
            Self::Fission { cache, .. } => cached_arc(&cache.exports, || {
                fission::parse_symbols(self.run(&["info", "--exports"])?)
            }),
        }
    }

    fn strings(&self) -> Result<Arc<Vec<StringItem>>, Error> {
        match self {
            Self::Fixture(f) => f
                .strings
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| missing("strings")),
            Self::Fission { cache, .. } => cached_arc(&cache.strings, || {
                fission::parse_strings(self.run(&["strings"])?)
            }),
        }
    }

    fn xrefs(&self) -> Result<Arc<Vec<Xref>>, Error> {
        match self {
            Self::Fixture(f) => f
                .xrefs
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| missing("xrefs")),
            Self::Fission { cache, .. } => {
                cached_arc(&cache.xrefs, || fission::parse_xrefs(self.run(&["xrefs"])?))
            }
        }
    }

    fn xref_index(&self) -> Result<Arc<XrefIndex>, Error> {
        match self {
            Self::Fixture(f) => f
                .xref_index
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| missing("xrefs")),
            Self::Fission { cache, .. } => {
                if let Some(index) = cache.xref_index.get() {
                    return Ok(Arc::clone(index));
                }
                let index = Arc::new(XrefIndex::new(self.xrefs()?));
                Ok(Arc::clone(cache.xref_index.get_or_init(|| index)))
            }
        }
    }

    /// The function holding `addr`, by this session's function list. Both
    /// backends resolve through it, so "no function here" is `not_found`
    /// and never a backend-specific failure.
    fn function_at(&self, addr: u64) -> Result<Function, Error> {
        let index = self.function_index()?;
        index
            .containing(addr)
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
            Self::Fission { cache, .. } => {
                let entry = function.address.clone();
                let cached = cache.disasm_functions.borrow().get(&entry).cloned();
                if let Some((chosen, instructions)) = cached {
                    if chosen != entry {
                        return Err(backend_error(format!(
                            "cached disasm is for {chosen}, the function list puts {} at {entry}",
                            address(addr)
                        )));
                    }
                    return Ok(FunctionDisassembly {
                        function,
                        instructions,
                    });
                }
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
                cache
                    .disasm_functions
                    .borrow_mut()
                    .insert(entry, (chosen, instructions.clone()));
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
            Self::Fission { cache, .. } => {
                let cached = cache.disasm_ranges.borrow().get(&(addr, count)).cloned();
                if let Some(rows) = cached {
                    return Ok(rows);
                }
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
                cache
                    .disasm_ranges
                    .borrow_mut()
                    .insert((addr, count), rows.clone());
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
            Self::Fission { cache, .. } => {
                let cached = cache.decompiled.borrow().get(&function.address).cloned();
                if let Some(code) = cached {
                    code
                } else {
                    let code = fission::parse_decompiled(self.run(&[
                        "decomp",
                        "--addr",
                        &function.address,
                    ])?)?;
                    if code.address == function.address {
                        cache
                            .decompiled
                            .borrow_mut()
                            .insert(function.address.clone(), code.clone());
                    }
                    code
                }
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
        if self.edit_methods().is_some() {
            caps.extend(EDIT_METHODS.iter().copied());
        }
        caps
    }

    fn edit_methods(&self) -> Option<&'static [&'static str]> {
        matches!(self, Self::Fixture(_)).then_some(EDIT_METHODS)
    }

    fn edit(&self, method: &str, params: &Value) -> Result<Value, Error> {
        let Self::Fixture(fixture) = self else {
            return Err(Error::new(
                "unsupported",
                "edit/1 is not supported by this backend",
            ));
        };
        let invalid = |error: serde_json::Error| {
            Error::new("invalid_params", format!("invalid edit params: {error}"))
        };
        match method {
            "edit.begin" => {
                let request: EditBeginParams =
                    serde_json::from_value(params.clone()).map_err(invalid)?;
                let result = fixture.edits.borrow_mut().begin(request.base_revision)?;
                Ok(json!(result))
            }
            "edit.set_name" => {
                let request: EditSetNameParams =
                    serde_json::from_value(params.clone()).map_err(invalid)?;
                let addr = parse_address(&request.address)?;
                let function = fixture
                    .function_index
                    .borrow()
                    .containing(addr)
                    .cloned()
                    .ok_or_else(|| not_found(addr))?;
                if request.name.trim().is_empty() {
                    return Err(Error::new("invalid_params", "name must not be blank"));
                }
                let key = function.address;
                fixture
                    .edits
                    .borrow_mut()
                    .stage(request.transaction, |tx| {
                        tx.names.insert(key, request.name);
                        Ok(())
                    })?;
                Ok(json!({}))
            }
            "edit.set_annotation" => {
                let request: EditSetAnnotationParams =
                    serde_json::from_value(params.clone()).map_err(invalid)?;
                let addr = address(parse_address(&request.address)?);
                fixture
                    .edits
                    .borrow_mut()
                    .stage(request.transaction, |tx| {
                        tx.annotations.insert(addr, request.text);
                        Ok(())
                    })?;
                Ok(json!({}))
            }
            "edit.set_type" => {
                let request: EditSetTypeParams =
                    serde_json::from_value(params.clone()).map_err(invalid)?;
                if request.type_name.trim().is_empty() {
                    return Err(Error::new("invalid_params", "type_name must not be blank"));
                }
                let addr = address(parse_address(&request.address)?);
                fixture
                    .edits
                    .borrow_mut()
                    .stage(request.transaction, |tx| {
                        tx.types.insert(addr, request.type_name);
                        Ok(())
                    })?;
                Ok(json!({}))
            }
            "edit.commit" => {
                let request: EditTransactionParams =
                    serde_json::from_value(params.clone()).map_err(invalid)?;
                let result = fixture.edits.borrow_mut().commit(request.transaction)?;
                let edits = fixture.edits.borrow();
                let old = Arc::clone(&fixture.functions.borrow());
                let mut functions = (*old).clone();
                let mut changed = false;
                for function in &mut functions {
                    if let Some(name) = edits.names.get(&function.address) {
                        if function.name != *name || function.name_is_generic {
                            function.name = name.clone();
                            function.name_is_generic = false;
                            changed = true;
                        }
                    }
                }
                if changed {
                    let functions = Arc::new(functions);
                    *fixture.function_index.borrow_mut() =
                        Arc::new(FunctionIndex::new(Arc::clone(&functions)));
                    *fixture.functions.borrow_mut() = functions;
                }
                Ok(json!(result))
            }
            "edit.rollback" => {
                let request: EditTransactionParams =
                    serde_json::from_value(params.clone()).map_err(invalid)?;
                fixture.edits.borrow_mut().rollback(request.transaction)?;
                Ok(json!({}))
            }
            "edit.snapshot" => {
                let snapshot = fixture.edits.borrow().snapshot();
                Ok(json!(snapshot))
            }
            other => Err(Error::new(
                "unsupported",
                format!("unknown edit method {other}"),
            )),
        }
    }

    fn filtered_xrefs(&self, method: &str, addr: u64) -> Result<Vec<Xref>, Error> {
        Ok(self.xref_index()?.lookup(method, addr))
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
        let is_xref = matches!(method, "xrefs.to" | "xrefs.from");
        if !is_xref && params.get("address").is_some_and(|value| !value.is_null()) {
            return Err(Error::new(
                "invalid_params",
                "address is only valid for xrefs.to and xrefs.from",
            ));
        }
        match method {
            "functions.list" => {
                let rows = self.functions()?;
                page(&rows, offset, limit)
            }
            "sections.list" => {
                let rows = self.sections()?;
                page(&rows, offset, limit)
            }
            "imports.list" => {
                let rows = self.imports()?;
                page(&rows, offset, limit)
            }
            "exports.list" => {
                let rows = self.exports()?;
                page(&rows, offset, limit)
            }
            "strings.list" => {
                let rows = self.strings()?;
                page(&rows, offset, limit)
            }
            "xrefs.to" | "xrefs.from" => {
                let addr = address_param(params)?;
                let rows = self.filtered_xrefs(method, addr)?;
                page(&rows, offset, limit)
            }
            other => Err(Error::new(
                "invalid_params",
                format!("{other} is not pageable"),
            )),
        }
    }

    fn dispatch_v1(&self, method: &str, params: &Value) -> Result<Value, Error> {
        if method == "analysis.page" {
            self.analysis_page(params)
        } else if method.starts_with("edit.") {
            self.edit(method, params)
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
            "functions.list" => to_json(&*self.functions()?),
            "memory.read" => {
                let addr = address_param(params)?;
                let size = sized_param(params, "size", MAX_READ as u64)? as usize;
                Ok(json!(self.read(addr, size)?))
            }
            "binary.info" => Ok(json!(self.info()?)),
            "sections.list" => to_json(&*self.sections()?),
            "imports.list" => to_json(&*self.imports()?),
            "exports.list" => to_json(&*self.exports()?),
            "strings.list" => to_json(&*self.strings()?),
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
const EDIT_METHODS: &[&str] = &[
    "edit.begin",
    "edit.set_name",
    "edit.set_annotation",
    "edit.set_type",
    "edit.commit",
    "edit.rollback",
    "edit.snapshot",
];

fn page<T: Serialize>(rows: &[T], offset: u64, limit: u64) -> Result<Value, Error> {
    let total = rows.len();
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(total);
    let end = start.saturating_add(limit as usize).min(total);
    let next = if end < total { Some(end as u64) } else { None };
    let items =
        serde_json::to_value(&rows[start..end]).map_err(|e| backend_error(e.to_string()))?;
    Ok(json!({
        "items": items,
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
        "edit.begin" => &["base_revision"],
        "edit.set_name" => &["transaction", "address", "name"],
        "edit.set_annotation" => &["transaction", "address", "text"],
        "edit.set_type" => &["transaction", "address", "type_name"],
        "edit.commit" | "edit.rollback" => &["transaction"],
        "edit.snapshot" => &[],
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
    let analysis_methods: Vec<String> = backend
        .capabilities()
        .into_iter()
        .chain(["analysis.page"])
        .map(str::to_string)
        .collect();
    let capabilities: Vec<String> = backend
        .capabilities_v1()
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut features = BTreeMap::new();
    features.insert("paging".into(), json!(true));
    features.insert("max_page_items".into(), json!(PAGE_MAX_ITEMS));
    let mut namespaces = vec![NamespaceInfo {
        name: ANALYSIS_NAMESPACE.into(),
        version: VERSION_V1,
        methods: analysis_methods,
        notifications: Vec::new(),
        features,
    }];
    if let Some(methods) = backend.edit_methods() {
        namespaces.push(NamespaceInfo {
            name: EDIT_NAMESPACE.into(),
            version: VERSION_V1,
            methods: methods.iter().map(|method| (*method).to_string()).collect(),
            notifications: Vec::new(),
            features: BTreeMap::new(),
        });
    }
    Ok(HelloV1Result {
        protocol,
        peer: Peer {
            name: backend.name().into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        namespaces,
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
            let fixture: RawFixture = serde_json::from_str(&fs::read_to_string(path)?)?;
            Backend::Fixture(Fixture::from_raw(fixture))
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
        let index = FunctionIndex::new(Arc::new(vec![
            function("0x2000", 0),
            function("0x1000", 0x10),
        ]));
        assert_eq!(
            index.containing(0x100f).map(|f| f.address.as_str()),
            Some("0x1000")
        );
        assert!(index.containing(0x1010).is_none());
        assert_eq!(
            index.containing(0x2000).map(|f| f.address.as_str()),
            Some("0x2000")
        );
        assert!(index.containing(0x2001).is_none());
        let end = FunctionIndex::new(Arc::new(vec![function("0xffffffffffffffff", 2)]));
        assert!(end.containing(0).is_none());
        assert_eq!(
            end.containing(u64::MAX).map(|f| f.address.as_str()),
            Some("0xffffffffffffffff")
        );
    }

    #[test]
    fn fission_backend_rejects_edit_namespace() {
        let backend = Backend::Fission {
            cli: "fission_cli".into(),
            binary: "target".into(),
            cache: Cache::default(),
        };
        assert_eq!(
            backend
                .dispatch_v1("edit.begin", &json!({}))
                .unwrap_err()
                .code,
            "unsupported"
        );
    }

    #[test]
    fn xref_index_matches_the_linear_filter() {
        let rows = Arc::new(vec![
            Xref {
                from: "0x10".into(),
                to: Some("0x20".into()),
                kind: "call".into(),
                origin: "instruction".into(),
                function: Some("0x10".into()),
            },
            Xref {
                from: "0x30".into(),
                to: Some("0x20".into()),
                kind: "jump".into(),
                origin: "instruction".into(),
                function: None,
            },
            Xref {
                from: "0x20".into(),
                to: None,
                kind: "relocation".into(),
                origin: "data".into(),
                function: None,
            },
        ]);
        let index = XrefIndex::new(rows);
        assert_eq!(index.lookup("xrefs.to", 0x20).len(), 2);
        assert_eq!(index.lookup("xrefs.from", 0x30)[0].kind, "jump");
        assert!(index.lookup("xrefs.to", 0x40).is_empty());
    }
}
