"""One read-only view of the active binary, shared by every profile.

Profiles translate a tool's object model onto this view; they never compute
analysis results of their own. Each list is fetched once per run: the binary
does not change while a script runs.
"""
import bisect
from dataclasses import dataclass
from typing import Optional

from . import ProtocolError

CODE_KINDS = frozenset({"call", "jump", "conditional_jump"})
DATA_KINDS = frozenset({"data_read", "data_write", "string_ref"})
#: Xref kinds that a disassembler would call a reference. The rest
#: (`export_ref`, `import_ref`, `global_symbol`, `relocation`, `unknown`)
#: are loader facts in Fission's index and are not shown as references, nor
#: is any row whose origin is not `instruction` or `data` (for example
#: `loader_metadata` or an unknown origin).
REFERENCE_KINDS = CODE_KINDS | DATA_KINDS

#: Architectures whose byte order is fixed by definition. ARM and AArch64
#: support both byte orders, so they need an explicit `endianness` in
#: `binary.info` rather than a guess from the architecture name.
FIXED_LITTLE_ENDIAN_ARCHES = frozenset({"x86", "x86_64"})


def _int(text):
    return int(text, 16)


@dataclass(frozen=True)
class Function:
    start: int
    name: str
    #: 0 when Fission does not know the extent.
    size: int

    @property
    def end(self):
        return self.start + max(self.size, 1)

    def __contains__(self, address):
        return self.start <= address < self.end


@dataclass(frozen=True)
class Section:
    name: str
    start: int
    size: int
    file_offset: int
    file_size: int
    readable: bool
    writable: bool
    executable: bool

    @property
    def end(self):
        return self.start + self.size

    @property
    def mapped(self):
        """Loaded into memory (an allocated section), not debug or metadata."""
        return self.readable or self.writable or self.executable


@dataclass(frozen=True)
class Symbol:
    address: int
    name: str
    kind: str
    library: Optional[str]


@dataclass(frozen=True)
class String:
    address: Optional[int]
    file_offset: int
    #: None for bytes outside every section (a file header).
    section: Optional[str]
    value: str


@dataclass(frozen=True)
class Instruction:
    address: int
    bytes: bytes
    text: str

    @property
    def size(self):
        return len(self.bytes)

    @property
    def mnemonic(self):
        return self.text.split(None, 1)[0] if self.text else ""


@dataclass(frozen=True)
class Xref:
    source: int
    #: None for a reference known only by symbol (an unresolved relocation);
    #: such rows are `relocation` kind and never in REFERENCE_KINDS.
    target: Optional[int]
    kind: str
    #: `instruction`, `data`, `loader_metadata` or `unknown`.
    origin: str
    function: Optional[int]

    @property
    def is_code(self):
        return self.kind in CODE_KINDS


@dataclass(frozen=True)
class Decompiled:
    address: int
    name: str
    code: str
    language: str


class Program:
    def __init__(self, client, binary=None):
        self.client = client
        self.binary = binary
        self._cache = {}
        #: How the active profile's tool names a function nobody named
        #: (`sub_401000`, `FUN_00401000`, ...): a function of the address
        #: only. It replaces every name the host marks `name_is_generic`
        #: (Fission's own `sub_<hex>`, or a blank name from v0.6.0).
        self.dummy_name = lambda address: f"sub_{address:x}"

    def _once(self, key, compute):
        if key not in self._cache:
            self._cache[key] = compute()
        return self._cache[key]

    def has(self, capability):
        return capability in self.client.capabilities

    # -- whole-binary facts --------------------------------------------------

    def info(self):
        return self._once("info", self.client.info)

    @property
    def bits(self):
        return self.info()["bits"]

    @property
    def arch(self):
        return self.info()["arch"]

    @property
    def entry(self):
        """The declared entry point, or None when the file declares none."""
        entry = self.info()["entry"]
        return None if entry is None else _int(entry)

    @property
    def image_base(self):
        return _int(self.info()["image_base"])

    def byteorder(self):
        explicit = self.info().get("endianness")
        if explicit in ("little", "big"):
            return explicit
        if explicit is not None:
            raise ProtocolError("unsupported", f"unknown byte order {explicit!r} reported by the host")
        if self.arch in FIXED_LITTLE_ENDIAN_ARCHES:
            return "little"
        raise ProtocolError("unsupported", f"byte order of {self.arch} is not reported by the host")

    # -- functions ------------------------------------------------------------

    def functions(self):
        def load():
            rows = sorted((Function(start, self.dummy_name(start) if self._generic(r) else r["name"], r["size"])
                           for r in self.client.functions() for start in [_int(r["address"])]),
                          key=lambda f: f.start)
            return rows, [f.start for f in rows]
        return self._once("functions", load)[0]

    @staticmethod
    def _generic(row):
        """Whether the engine made this name from the address (or left it
        blank), so the profile's own placeholder replaces it."""
        return bool(row.get("name_is_generic")) or not row["name"].strip()

    def function_at(self, address):
        """The function whose entry is exactly `address`."""
        rows, starts = self.functions(), self._cache["functions"][1]
        i = bisect.bisect_left(starts, address)
        return rows[i] if i < len(rows) and rows[i].start == address else None

    def function_containing(self, address):
        rows, starts = self.functions(), self._cache["functions"][1]
        i = bisect.bisect_right(starts, address) - 1
        return rows[i] if i >= 0 and address in rows[i] else None

    def functions_named(self, name):
        return [f for f in self.functions() if f.name == name]

    # -- sections, symbols, strings ------------------------------------------

    def sections(self):
        return self._once("sections", lambda: [
            Section(s["name"], _int(s["address"]), s["size"], _int(s["file_offset"]), s["file_size"],
                    s["readable"], s["writable"], s["executable"])
            for s in self.client.sections()])

    def mapped_sections(self):
        return [s for s in self.sections() if s.mapped and s.size > 0]

    def section_containing(self, address):
        return next((s for s in self.mapped_sections() if s.start <= address < s.end), None)

    def _symbols(self, key, fetch):
        return self._once(key, lambda: [Symbol(_int(s["address"]), s["name"], s["kind"], s["library"])
                                        for s in fetch()])

    def imports(self):
        return self._symbols("imports", self.client.imports)

    def exports(self):
        return self._symbols("exports", self.client.exports)

    def strings(self):
        return self._once("strings", lambda: [
            String(None if s["address"] is None else _int(s["address"]), _int(s["file_offset"]),
                   s["section"], s["value"])
            for s in self.client.strings()])

    def name_at(self, address):
        """A name that starts exactly at `address`: a function, export or import."""
        function = self.function_at(address)
        if function:
            return function.name
        for symbol in self.exports() if self.has("exports.list") else []:
            if symbol.address == address:
                return symbol.name
        for symbol in self.imports() if self.has("imports.list") else []:
            if symbol.address == address:
                return symbol.name
        return None

    def address_of(self, name):
        """The address a name stands for, or None. Ambiguous names are refused."""
        found = {f.start for f in self.functions_named(name)}
        for getter, cap in ((self.exports, "exports.list"), (self.imports, "imports.list")):
            if self.has(cap):
                found.update(s.address for s in getter() if s.name == name)
        if len(found) > 1:
            raise ProtocolError("ambiguous", f"{name} names {len(found)} addresses")
        return next(iter(found), None)

    # -- bytes ----------------------------------------------------------------

    def read(self, address, size):
        """Mapped bytes, or None when the range is not wholly mapped."""
        try:
            return self.client.read(address, size)
        except ProtocolError as exc:
            if exc.code == "unmapped":
                return None
            raise

    def read_int(self, address, size, signed=False):
        order = self.byteorder()
        data = self.read(address, size)
        if data is None:
            return None
        return int.from_bytes(data, order, signed=signed)

    # -- code -----------------------------------------------------------------

    @staticmethod
    def _instruction(row):
        return Instruction(_int(row["address"]), bytes(row["bytes"]), row["text"])

    def instructions(self, function_address):
        """Every instruction of the function containing `function_address`."""
        key = ("listing", function_address)
        listing = self._once(key, lambda: self.client.disasm_function(function_address))
        return [self._instruction(i) for i in listing["instructions"]]

    def instruction_at(self, address):
        try:
            rows = self.client.disasm_range(address, 1)
        except ProtocolError as exc:
            if exc.code in ("not_found", "unmapped"):
                return None
            raise
        return self._instruction(rows[0]) if rows else None

    def disassemble(self, address, count):
        return [self._instruction(i) for i in self.client.disasm_range(address, count)]

    def decompile(self, address):
        row = self._once(("decompile", address), lambda: self.client.decompile(address))
        return Decompiled(_int(row["address"]), row["name"], row["code"], row["language"])

    # -- cross-references -----------------------------------------------------

    @staticmethod
    def _xref(row):
        function, target = row["function"], row["to"]
        return Xref(_int(row["from"]), None if target is None else _int(target), row["kind"], row["origin"],
                    None if function is None else _int(function))

    @staticmethod
    def _is_reference(xref, kinds):
        return xref.kind in kinds and xref.origin in ("instruction", "data")

    def xrefs_to(self, address, kinds=REFERENCE_KINDS):
        rows = self._once(("to", address), lambda: self.client.xrefs_to(address))
        return [x for x in map(self._xref, rows) if self._is_reference(x, kinds)]

    def xrefs_from(self, address, kinds=REFERENCE_KINDS):
        rows = self._once(("from", address), lambda: self.client.xrefs_from(address))
        return [x for x in map(self._xref, rows) if self._is_reference(x, kinds)]

    def callers(self, function):
        """Functions with a call to `function`'s entry, by enclosing function."""
        found = {x.function for x in self.xrefs_to(function.start, {"call"}) if x.function is not None}
        return [f for f in map(self.function_at, sorted(found)) if f]

    def callees(self, function):
        """Functions `function` calls: call sites inside its own listing."""
        targets = set()
        for instruction in self.instructions(function.start):
            targets.update(x.target for x in self.xrefs_from(instruction.address, {"call"}))
        return [f for f in map(self.function_at, sorted(targets)) if f]
