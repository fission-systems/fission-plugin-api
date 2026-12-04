"""angr subset: Project, loader, knowledge-base functions, CFGFast, Decompiler.

Differences that are inherent, not bugs:
- `kb.functions` holds Fission's function discovery from the start; angr
  fills it only after a CFG. `analyses.CFGFast()` therefore returns at once
  with that knowledge base; its `graph` and `model` raise unsupported (Fission
  does not hand out a basic-block graph here).
- `analyses.Decompiler(f).codegen.text` is Fission's pseudocode, not AIL.
- No SimState, SimProcedure, factory, or solver.
"""
from pathlib import Path

from .. import ProtocolError
from . import module, unsupported

#: Fission architecture name -> archinfo name. ARM is left out: archinfo
#: splits it into ARMEL / ARMHF / ARMCortexM by facts the host does not report.
_ARCH = {"x86": "X86", "x86_64": "AMD64", "arm64": "AARCH64"}


class Arch:
    def __init__(self, name, bits):
        self.name = name
        self.bits = bits
        self.bytes = bits // 8
        self.memory_endness = "Iend_LE"

    def __repr__(self):
        return f"<Arch {self.name} (LE)>"


class Function:
    def __init__(self, project, function):
        self.project = project
        self._f = function
        self.addr = function.start
        self.name = function.name
        self.size = function.size

    @property
    def binary_name(self):
        return Path(self.project.filename).name if self.project.filename else None

    def __repr__(self):
        return f"<Function {self.name} ({self.addr:#x})>"


class FunctionManager:
    """`kb.functions`: a mapping keyed by address that also looks names up."""

    def __init__(self, project, program):
        self._project = project
        self._program = program
        self._by_addr = None

    def _all(self):
        if self._by_addr is None:
            self._by_addr = {f.start: Function(self._project, f) for f in self._program.functions()}
        return self._by_addr

    def __getitem__(self, key):
        if isinstance(key, str):
            found = self.function(name=key)
            if found is None:
                raise KeyError(key)
            return found
        return self._all()[key]

    def __contains__(self, key):
        if isinstance(key, str):
            return self.function(name=key) is not None
        return key in self._all()

    def __iter__(self):
        return iter(self._all())

    def __len__(self):
        return len(self._all())

    def keys(self):
        return self._all().keys()

    def values(self):
        return self._all().values()

    def items(self):
        return self._all().items()

    def get_by_addr(self, addr):
        return self._all()[addr]

    def function(self, addr=None, name=None, create=False, syscall=False, plt=None):
        if create or syscall or plt is not None:
            unsupported("FunctionManager.function create/syscall/plt")
        if addr is not None:
            found = self._all().get(addr)
            return found if found and (name is None or found.name == name) else None
        if name is not None:
            return next((f for f in self._all().values() if f.name == name), None)
        return None

    def floor_func(self, addr):
        function = self._program.function_containing(addr)
        return self._all().get(function.start) if function else None


class Section:
    def __init__(self, section):
        self.name = section.name
        self.vaddr = self.min_addr = section.start
        self.memsize = section.size
        self.max_addr = section.end - 1
        self.offset = section.file_offset
        self.filesize = section.file_size
        self.is_readable = section.readable
        self.is_writable = section.writable
        self.is_executable = section.executable

    def contains_addr(self, addr):
        return self.vaddr <= addr < self.vaddr + self.memsize

    def __repr__(self):
        return f"<{self.name} | offset {self.offset:#x}, vaddr {self.vaddr:#x}, size {self.memsize:#x}>"


class Symbol:
    def __init__(self, name, address):
        self.name = name
        self.rebased_addr = self.linked_addr = address


class Memory:
    def __init__(self, program):
        self._program = program

    def load(self, addr, n):
        data = self._program.read(addr, n)
        if data is None:
            # cle's Clemory raises KeyError for an unmapped address.
            raise KeyError(addr)
        return data


class MainObject:
    def __init__(self, program, filename):
        self._program = program
        self.binary = filename

    @property
    def sections(self):
        return [Section(s) for s in self._program.mapped_sections()]

    def find_section_containing(self, addr):
        section = self._program.section_containing(addr)
        return Section(section) if section else None

    @property
    def min_addr(self):
        return min(s.start for s in self._program.mapped_sections())

    @property
    def max_addr(self):
        return max(s.end for s in self._program.mapped_sections()) - 1

    @property
    def entry(self):
        return self._program.entry

    @property
    def mapped_base(self):
        return self._program.image_base


class Loader:
    def __init__(self, program, filename):
        self.main_object = MainObject(program, filename)
        self.memory = Memory(program)
        self._program = program

    @property
    def all_objects(self):
        return [self.main_object]

    def find_symbol(self, name):
        address = self._program.address_of(name)
        return None if address is None else Symbol(name, address)

    def find_object_containing(self, addr):
        return self.main_object if self._program.section_containing(addr) else None


class CFGResult:
    def __init__(self, kb):
        self.kb = kb
        self.functions = kb.functions

    @property
    def graph(self):
        unsupported("CFG graph: Fission does not hand out a basic-block graph")

    @property
    def model(self):
        unsupported("CFG model: Fission does not hand out a basic-block graph")


class Codegen:
    def __init__(self, text):
        self.text = text


class DecompilerResult:
    def __init__(self, codegen, func):
        self.codegen = codegen
        self.func = func


class Unsupported:
    def __init__(self, what):
        self._what = what

    def __getattr__(self, name):
        unsupported(f"{self._what}.{name}")


def install(program):
    program.dummy_name = lambda address: f"sub_{address:x}"
    class Analyses:
        def __init__(self, project):
            self._project = project

        def CFGFast(self, **kwargs):
            return CFGResult(self._project.kb)

        def Decompiler(self, func, cfg=None, **kwargs):
            if kwargs:
                unsupported(f"Decompiler options {sorted(kwargs)}")
            address = func.addr if isinstance(func, Function) else int(func)
            try:
                decompiled = program.decompile(address)
            except ProtocolError as exc:
                if exc.code in ("not_found", "analysis_failed"):
                    # angr leaves codegen None when decompilation fails.
                    return DecompilerResult(None, func)
                raise
            return DecompilerResult(Codegen(decompiled.code), func)

        def __getattr__(self, name):
            unsupported(f"analyses.{name}")

    class Project:
        def __init__(self, thing, auto_load_libs=None, load_options=None, **kwargs):
            if program.binary is None or Path(str(thing)).resolve() != Path(program.binary).resolve():
                raise ProtocolError("unsupported", "Project must refer to the active binary")
            libs = (load_options or {}).get("auto_load_libs", auto_load_libs)
            if libs:
                unsupported("auto_load_libs=True: only the main object is loaded")
            if kwargs or set(load_options or {}) - {"auto_load_libs"}:
                unsupported(f"Project options {sorted(set(kwargs) | set(load_options or {}))}")
            self.filename = str(thing)
            self.loader = Loader(program, self.filename)
            self.kb = type("KnowledgeBase", (), {})()
            self.kb.functions = FunctionManager(self, program)
            self.analyses = Analyses(self)
            self.factory = Unsupported("factory")

        @property
        def arch(self):
            name = _ARCH.get(program.arch)
            if name is None:
                unsupported(f"archinfo name for {program.arch}")
            return Arch(name, program.bits)

        @property
        def entry(self):
            return program.entry

    module("angr", Project=Project)
    return {}
