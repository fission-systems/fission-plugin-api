"""Binary Ninja Python API subset: `binaryninja.load` and BinaryView.

A script gets `bv` as a global (as in the scripting console) and can also call
`binaryninja.load(path)` headlessly. Analysis is Fission's, so
`update_analysis_and_wait()` returns at once.

Differences that are inherent, not bugs:
- No IL. `Function.llil/mlil/hlil` raise unsupported; there is no lifted IL
  to map without inventing semantics.
- `get_disassembly` returns Fission's syntax, not Binary Ninja's tokens.
- `read` returns b"" for a range that is not wholly mapped (Binary Ninja would
  return the readable prefix).
"""
from pathlib import Path

from .. import ProtocolError
from . import module, unsupported

#: Fission architecture name -> Binary Ninja architecture name. Others raise
#: rather than guess (Binary Ninja splits ARM by mode and MIPS by endianness).
_ARCH = {"x86": "x86", "x86_64": "x86_64", "arm64": "aarch64"}


class Architecture:
    def __init__(self, name, bits):
        self.name = name
        self.address_size = bits // 8

    def __repr__(self):
        return f"<arch: {self.name}>"


class Symbol:
    def __init__(self, name, address):
        self.name = self.full_name = self.short_name = self.raw_name = name
        self.address = address

    def __repr__(self):
        return f"<Symbol: {self.name} @ {self.address:#x}>"


class Section:
    def __init__(self, section):
        self.name = section.name
        self.start = section.start
        self.end = section.end
        self.length = section.size

    def __len__(self):
        return self.length

    def __repr__(self):
        return f"<section {self.name}: {self.start:#x}-{self.end:#x}>"


class Segment:
    def __init__(self, section):
        self.start = section.start
        self.end = section.end
        self.length = section.size
        self.readable = section.readable
        self.writable = section.writable
        self.executable = section.executable

    def __len__(self):
        return self.length


class StringReference:
    def __init__(self, string):
        self.start = string.address
        self.value = string.value
        self.length = len(string.value)

    def __str__(self):
        return self.value

    def __repr__(self):
        return f"<StringReference: {self.start:#x}, len {self.length:#x}>"


class ReferenceSource:
    def __init__(self, view, xref):
        self.address = xref.source
        self.function = view.get_function_at(xref.function) if xref.function is not None else None
        self.view = view

    def __repr__(self):
        return f"<ref: {self.address:#x}>"


class Function:
    def __init__(self, view, function):
        self._view = view
        self._function = function
        self.start = function.start
        self.name = function.name
        self.symbol = Symbol(function.name, function.start)
        self.view = view

    @property
    def lowest_address(self):
        return self._function.start

    @property
    def highest_address(self):
        return self._function.end - 1

    @property
    def total_bytes(self):
        return self._function.size

    @property
    def callers(self):
        return [self._view._wrap(f) for f in self._view._program.callers(self._function)]

    @property
    def callees(self):
        return [self._view._wrap(f) for f in self._view._program.callees(self._function)]

    @property
    def llil(self):
        unsupported("Binary Ninja LLIL")

    @property
    def mlil(self):
        unsupported("Binary Ninja MLIL")

    @property
    def hlil(self):
        unsupported("Binary Ninja HLIL")

    def __eq__(self, other):
        return isinstance(other, Function) and other.start == self.start

    def __hash__(self):
        return hash(self.start)

    def __repr__(self):
        return f"<func: {self._view.arch.name if self._view._arch_known() else '?'}@{self.start:#x}>"


class BinaryView:
    def __init__(self, program):
        self._program = program
        self._functions = None
        self.file = type("FileMetadata", (), {"filename": program.binary})()

    def _wrap(self, function):
        return self.get_function_at(function.start)

    def _arch_known(self):
        return self._program.has("binary.info") and self._program.arch in _ARCH

    @property
    def functions(self):
        if self._functions is None:
            self._functions = {f.start: Function(self, f) for f in self._program.functions()}
        return list(self._functions.values())

    def get_function_at(self, addr, plat=None):
        if plat is not None:
            unsupported("get_function_at with a platform")
        self.functions
        return self._functions.get(addr)

    def get_functions_at(self, addr):
        function = self.get_function_at(addr)
        return [function] if function else []

    def get_functions_containing(self, addr, plat=None):
        function = self._program.function_containing(addr)
        return [self.get_function_at(function.start)] if function else []

    def get_functions_by_name(self, name, plat=None, ordered_filter=None):
        return [self.get_function_at(f.start) for f in self._program.functions_named(name)]

    def read(self, addr, length):
        return self._program.read(addr, length) or b""

    def is_valid_offset(self, addr):
        return self._program.section_containing(addr) is not None

    @property
    def arch(self):
        name = _ARCH.get(self._program.arch)
        if name is None:
            unsupported(f"Binary Ninja architecture name for {self._program.arch}")
        return Architecture(name, self._program.bits)

    @property
    def address_size(self):
        return self._program.bits // 8

    @property
    def entry_point(self):
        entry = self._program.entry
        if entry is None:
            unsupported("entry_point: the file declares no entry point")
        return entry

    @property
    def entry_function(self):
        entry = self._program.entry
        return None if entry is None else self.get_function_at(entry)

    @property
    def start(self):
        return min((s.start for s in self._program.mapped_sections()), default=0)

    @property
    def end(self):
        return max((s.end for s in self._program.mapped_sections()), default=0)

    @property
    def sections(self):
        return {s.name: Section(s) for s in self._program.mapped_sections()}

    def get_sections_at(self, addr):
        return [Section(s) for s in self._program.mapped_sections() if s.start <= addr < s.end]

    @property
    def segments(self):
        return [Segment(s) for s in self._program.mapped_sections()]

    @property
    def strings(self):
        return [StringReference(s) for s in self._program.strings() if s.address is not None]

    def get_symbol_at(self, addr, namespace=None):
        name = self._program.name_at(addr)
        return Symbol(name, addr) if name else None

    def get_symbols_by_name(self, name, namespace=None, ordered_filter=None):
        address = self._program.address_of(name)
        return [] if address is None else [Symbol(name, address)]

    def get_code_refs(self, addr, length=None):
        if length is not None:
            unsupported("get_code_refs with a length")
        return [ReferenceSource(self, x) for x in self._program.xrefs_to(addr) if x.is_code]

    def get_code_refs_from(self, addr, func=None, arch=None, length=None):
        return [x.target for x in self._program.xrefs_from(addr) if x.is_code]

    def get_data_refs(self, addr, length=None):
        return [x.source for x in self._program.xrefs_to(addr) if not x.is_code]

    def get_data_refs_from(self, addr, length=None):
        return [x.target for x in self._program.xrefs_from(addr) if not x.is_code]

    def get_disassembly(self, addr, arch=None):
        instruction = self._program.instruction_at(addr)
        return instruction.text if instruction else None

    def update_analysis_and_wait(self):
        return None

    def update_analysis(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __len__(self):
        return self.end - self.start


def install(program):
    program.dummy_name = lambda address: f"sub_{address:x}"
    view = BinaryView(program)

    def load(source, update_analysis=True, progress_func=None, options=None):
        if options:
            unsupported("binaryninja.load options")
        if program.binary is None or Path(str(source)).resolve() != Path(program.binary).resolve():
            raise ProtocolError("unsupported", "load() must name the active binary")
        return view

    module("binaryninja", BinaryView=BinaryView, Function=Function, Symbol=Symbol, Architecture=Architecture,
           load=load, open_view=load)
    return {"bv": view}
