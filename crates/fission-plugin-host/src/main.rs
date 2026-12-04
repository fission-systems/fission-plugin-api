//! Read-only reference host. Production Fission integration is a later milestone.
//!
//! The `--binary` backend speaks Fission's published CLI contract; see
//! `fission.rs`. The `--fixture` backend serves a JSON file for reproducible
//! conformance tests and advertises only what the file provides.
mod fission;

use fission::{backend_error, contract_data};
use fission_plugin_protocol::{
    address, parse_address, BinaryInfo, Decompiled, Error, Function, FunctionDisassembly, Instruction, Outcome,
    Request, Response, Section, StringItem, Symbol, Xref, MAX_DISASM, MAX_READ, VERSION,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    cell::OnceCell,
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
    Fission { cli: String, binary: String, cache: Cache },
}

fn cached<T: Clone>(cell: &OnceCell<T>, compute: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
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
    Error::new("not_found", format!("no function contains {}", address(addr)))
}

fn address_param(req: &Request) -> Result<u64, Error> {
    let text = req.params["address"]
        .as_str()
        .ok_or_else(|| Error::new("invalid_params", "expected an address"))?;
    parse_address(text)
}

fn sized_param(req: &Request, name: &str, max: u64) -> Result<u64, Error> {
    req.params[name]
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
    fn run(&self, args: &[&str]) -> Result<Value, Error> {
        let Self::Fission { cli, binary, .. } = self else { unreachable!("CLI call on fixture backend") };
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
                caps.extend(all.iter().zip(has).filter(|(_, has)| *has).map(|(cap, _)| *cap));
            }
        }
        caps
    }

    fn functions(&self) -> Result<Vec<Function>, Error> {
        match self {
            Self::Fixture(f) => Ok(f.functions.clone()),
            Self::Fission { cache, .. } => cached(&cache.functions, || fission::parse_functions(self.run(&["list"])?)),
        }
    }

    fn read(&self, addr: u64, size: usize) -> Result<Vec<u8>, Error> {
        match self {
            Self::Fixture(f) => {
                let base = parse_address(&f.base)?;
                let unmapped = || Error::new("unmapped", "range is not wholly mapped");
                let offset = addr.checked_sub(base).and_then(|n| usize::try_from(n).ok()).ok_or_else(unmapped)?;
                let end = offset.checked_add(size).ok_or_else(unmapped)?;
                Ok(f.bytes.get(offset..end).ok_or_else(unmapped)?.to_vec())
            }
            Self::Fission { .. } => {
                if size == 0 {
                    return Ok(Vec::new());
                }
                let (addr_text, count) = (address(addr), size.to_string());
                fission::parse_read(self.run(&["hex", "--addr", &addr_text, "--count", &count])?, addr, size)
            }
        }
    }

    fn info(&self) -> Result<BinaryInfo, Error> {
        match self {
            Self::Fixture(f) => f.info.clone().ok_or_else(|| missing("info")),
            Self::Fission { cache, .. } => cached(&cache.info, || fission::parse_info(self.run(&["info"])?)),
        }
    }

    fn sections(&self) -> Result<Vec<Section>, Error> {
        match self {
            Self::Fixture(f) => f.sections.clone().ok_or_else(|| missing("sections")),
            Self::Fission { cache, .. } => {
                cached(&cache.sections, || fission::parse_sections(self.run(&["info", "--sections"])?))
            }
        }
    }

    fn imports(&self) -> Result<Vec<Symbol>, Error> {
        match self {
            Self::Fixture(f) => f.imports.clone().ok_or_else(|| missing("imports")),
            Self::Fission { cache, .. } => {
                cached(&cache.imports, || fission::parse_symbols(self.run(&["info", "--imports"])?))
            }
        }
    }

    fn exports(&self) -> Result<Vec<Symbol>, Error> {
        match self {
            Self::Fixture(f) => f.exports.clone().ok_or_else(|| missing("exports")),
            Self::Fission { cache, .. } => {
                cached(&cache.exports, || fission::parse_symbols(self.run(&["info", "--exports"])?))
            }
        }
    }

    fn strings(&self) -> Result<Vec<StringItem>, Error> {
        match self {
            Self::Fixture(f) => f.strings.clone().ok_or_else(|| missing("strings")),
            Self::Fission { cache, .. } => cached(&cache.strings, || fission::parse_strings(self.run(&["strings"])?)),
        }
    }

    fn xrefs(&self) -> Result<Vec<Xref>, Error> {
        match self {
            Self::Fixture(f) => f.xrefs.clone().ok_or_else(|| missing("xrefs")),
            Self::Fission { cache, .. } => cached(&cache.xrefs, || fission::parse_xrefs(self.run(&["xrefs"])?)),
        }
    }

    /// The function holding `addr`, by this session's function list. Both
    /// backends resolve through it, so "no function here" is `not_found`
    /// and never a backend-specific failure.
    fn function_at(&self, addr: u64) -> Result<Function, Error> {
        containing(&self.functions()?, addr).cloned().ok_or_else(|| not_found(addr))
    }

    fn disasm_function(&self, addr: u64) -> Result<FunctionDisassembly, Error> {
        let function = self.function_at(addr)?;
        match self {
            Self::Fixture(f) => {
                let all = f.instructions.as_ref().ok_or_else(|| missing("instructions"))?;
                let begin = start(&function);
                let instructions = all
                    .iter()
                    .filter(|i| {
                        let a = parse_address(&i.address).expect("canonical");
                        a >= begin && a - begin < function.size.max(1)
                    })
                    .cloned()
                    .collect();
                Ok(FunctionDisassembly { function, instructions })
            }
            Self::Fission { .. } => {
                let entry = function.address.clone();
                let (chosen, instructions) =
                    fission::parse_disasm_function(self.run(&["disasm", "--function", "--addr", &entry])?)?;
                if chosen != entry {
                    return Err(backend_error(format!(
                        "disasm chose the function at {chosen}, the function list puts {} at {entry}",
                        address(addr)
                    )));
                }
                // A function of unknown size (0) lists up to where Fission's
                // linear walk stopped; that listing is Fission's, not a guess.
                Ok(FunctionDisassembly { function, instructions })
            }
        }
    }

    fn disasm_range(&self, addr: u64, count: u64) -> Result<Vec<Instruction>, Error> {
        if count == 0 {
            return Ok(Vec::new());
        }
        match self {
            Self::Fixture(f) => {
                let all = f.instructions.as_ref().ok_or_else(|| missing("instructions"))?;
                let first = all
                    .iter()
                    .position(|i| i.address == address(addr))
                    .ok_or_else(|| Error::new("not_found", format!("no instruction starts at {}", address(addr))))?;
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
                    return Err(backend_error("disasm did not start at the requested address"));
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
                .ok_or_else(|| Error::new("analysis_failed", "the fixture has no code for this function"))?,
            Self::Fission { .. } => fission::parse_decompiled(self.run(&["decomp", "--addr", &function.address])?)?,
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

    fn call(&self, req: &Request) -> Result<Value, Error> {
        if req.version != VERSION {
            return Err(Error::new("version_mismatch", "only protocol v0 is supported"));
        }
        let method = req.method.as_str();
        if method != "hello" && !self.capabilities().contains(&method) {
            return Err(Error::new("unsupported", format!("unknown or unavailable method {method}")));
        }
        match method {
            "hello" => {
                let name = match self {
                    Self::Fixture(_) => "fixture",
                    Self::Fission { .. } => "fission-cli",
                };
                Ok(json!({"backend": name, "capabilities": self.capabilities()}))
            }
            "functions.list" => Ok(json!(self.functions()?)),
            "memory.read" => {
                let addr = address_param(req)?;
                let size = sized_param(req, "size", MAX_READ as u64)? as usize;
                Ok(json!(self.read(addr, size)?))
            }
            "binary.info" => Ok(json!(self.info()?)),
            "sections.list" => Ok(json!(self.sections()?)),
            "imports.list" => Ok(json!(self.imports()?)),
            "exports.list" => Ok(json!(self.exports()?)),
            "strings.list" => Ok(json!(self.strings()?)),
            "disasm.function" => Ok(json!(self.disasm_function(address_param(req)?)?)),
            "disasm.range" => {
                let addr = address_param(req)?;
                Ok(json!(self.disasm_range(addr, sized_param(req, "count", MAX_DISASM)?)?))
            }
            "decompile.function" => Ok(json!(self.decompile(address_param(req)?)?)),
            "xrefs.to" | "xrefs.from" => {
                let target = address(address_param(req)?);
                let rows: Vec<Xref> = self
                    .xrefs()?
                    .into_iter()
                    .filter(|x| if method == "xrefs.to" { x.to.as_ref() == Some(&target) } else { x.from == target })
                    .collect();
                Ok(json!(rows))
            }
            _ => unreachable!("capabilities() lists only handled methods"),
        }
    }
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
    for line in io::stdin().lock().lines() {
        let line = line?;
        let req: Request = serde_json::from_str(&line)?;
        let outcome = match backend.call(&req) {
            Ok(result) => Outcome::Ok { result },
            Err(error) => Outcome::Err { error },
        };
        serde_json::to_writer(&mut out, &Response { version: VERSION, id: req.id, outcome })?;
        out.write_all(b"\n")?;
        out.flush()?;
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
        assert_eq!(containing(&functions, 0x100f).map(|f| f.address.as_str()), Some("0x1000"));
        assert!(containing(&functions, 0x1010).is_none());
        assert_eq!(containing(&functions, 0x2000).map(|f| f.address.as_str()), Some("0x2000"));
        assert!(containing(&functions, 0x2001).is_none());
        assert!(containing(&[function("0xffffffffffffffff", 2)], 0).is_none());
    }
}
