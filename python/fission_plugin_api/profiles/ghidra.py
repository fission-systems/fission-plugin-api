"""Ghidra Python script subset (GhidraScript / FlatProgramAPI globals).

Works for Jython-style script globals and for PyGhidra's headless
`pyghidra.open_program(path)`. Values follow the Java API's shape where a
script can observe it: `getBytes` returns signed bytes, iterators answer both
`hasNext()/next()` and Python iteration.

Differences that are inherent, not bugs:
- DecompInterface returns Fission's pseudocode; `getHighFunction()` (P-code)
  raises unsupported rather than present Fission's IR as Ghidra's.
- Instruction text is Fission's syntax.
- No transactions, no writes, no `ask*` dialogs.
"""
import os
from contextlib import contextmanager
from pathlib import Path

from .. import ProtocolError
from . import module, unsupported


class Address:
    def __init__(self, value):
        self.value = value

    def getOffset(self):
        return self.value

    def add(self, displacement):
        return Address(self.value + displacement)

    def subtract(self, other):
        if isinstance(other, Address):
            return self.value - other.value
        return Address(self.value - other)

    def next(self):
        return Address(self.value + 1)

    def compareTo(self, other):
        return (self.value > other.value) - (self.value < other.value)

    def equals(self, other):
        return self == other

    def __eq__(self, other):
        return isinstance(other, Address) and other.value == self.value

    def __lt__(self, other):
        return self.value < other.value

    def __hash__(self):
        return hash(self.value)

    def __str__(self):
        return format(self.value, "x")

    toString = __str__

    def __repr__(self):
        return f"Address({self})"


def _offset(address):
    return address.getOffset() if isinstance(address, Address) else int(address)


class JavaIterator:
    """A Java iterator that Python can also iterate."""

    def __init__(self, items):
        self._items = list(items)
        self._i = 0

    def hasNext(self):
        return self._i < len(self._items)

    def next(self):
        if not self.hasNext():
            raise StopIteration
        self._i += 1
        return self._items[self._i - 1]

    __next__ = next

    def __iter__(self):
        return self


class AddressSet:
    def __init__(self, start, end_inclusive):
        self._min, self._max = start, end_inclusive

    def getMinAddress(self):
        return Address(self._min)

    def getMaxAddress(self):
        return Address(self._max)

    def getNumAddresses(self):
        return self._max - self._min + 1

    def contains(self, address):
        return self._min <= _offset(address) <= self._max


class RefType:
    def __init__(self, kind):
        self._kind = kind

    def isCall(self):
        return self._kind == "call"

    def isJump(self):
        return self._kind in ("jump", "conditional_jump")

    def isConditional(self):
        return self._kind == "conditional_jump"

    def isFlow(self):
        return self.isCall() or self.isJump()

    def isData(self):
        return not self.isFlow()

    def isRead(self):
        return self._kind in ("data_read", "string_ref")

    def isWrite(self):
        return self._kind == "data_write"

    def __str__(self):
        return {"call": "UNCONDITIONAL_CALL", "jump": "UNCONDITIONAL_JUMP", "conditional_jump": "CONDITIONAL_JUMP",
                "data_read": "READ", "data_write": "WRITE", "string_ref": "DATA"}[self._kind]

    toString = __str__


class Reference:
    def __init__(self, xref):
        self._xref = xref

    def getFromAddress(self):
        return Address(self._xref.source)

    def getToAddress(self):
        return Address(self._xref.target)

    def getReferenceType(self):
        return RefType(self._xref.kind)

    def __str__(self):
        return f"From: {self.getFromAddress()} To: {self.getToAddress()} Type: {self.getReferenceType()}"


class Instruction:
    def __init__(self, instruction):
        self._i = instruction

    def getAddress(self):
        return Address(self._i.address)

    def getMinAddress(self):
        return self.getAddress()

    def getLength(self):
        return self._i.size

    def getBytes(self):
        return [b - 256 if b > 127 else b for b in self._i.bytes]

    def getMnemonicString(self):
        return self._i.mnemonic

    def __str__(self):
        return self._i.text

    toString = __str__


class MemoryBlock:
    def __init__(self, section):
        self._s = section

    def getName(self):
        return self._s.name

    def getStart(self):
        return Address(self._s.start)

    def getEnd(self):
        return Address(self._s.end - 1)

    def getSize(self):
        return self._s.size

    def isRead(self):
        return self._s.readable

    def isWrite(self):
        return self._s.writable

    def isExecute(self):
        return self._s.executable

    def isInitialized(self):
        return self._s.file_size > 0

    def contains(self, address):
        return self._s.start <= _offset(address) < self._s.end


class Function:
    def __init__(self, program, function):
        self._program = program
        self._f = function

    def getName(self):
        return self._f.name

    def getEntryPoint(self):
        return Address(self._f.start)

    def getBody(self):
        return AddressSet(self._f.start, self._f.end - 1)

    def getCallingFunctions(self, monitor=None):
        return {Function(self._program, f) for f in self._program.callers(self._f)}

    def getCalledFunctions(self, monitor=None):
        return {Function(self._program, f) for f in self._program.callees(self._f)}

    def getProgram(self):
        unsupported("Function.getProgram")

    def __eq__(self, other):
        return isinstance(other, Function) and other._f.start == self._f.start

    def __hash__(self):
        return hash(self._f.start)

    def __str__(self):
        return self._f.name

    toString = __str__


class DecompiledFunction:
    def __init__(self, code):
        self._code = code

    def getC(self):
        return self._code


class DecompileResults:
    def __init__(self, code=None, error=""):
        self._code, self._error = code, error

    def decompileCompleted(self):
        return self._code is not None

    def getDecompiledFunction(self):
        return None if self._code is None else DecompiledFunction(self._code)

    def getErrorMessage(self):
        return self._error

    def getHighFunction(self):
        unsupported("HighFunction: Fission does not expose Ghidra P-code")


class ConsoleTaskMonitor:
    def isCancelled(self):
        return False

    def checkCancelled(self):
        return None

    def setMessage(self, message):
        return None


class TaskMonitor:
    DUMMY = ConsoleTaskMonitor()


def install(program):
    program.dummy_name = lambda address: f"FUN_{address:08x}"
    def wrap(function):
        return None if function is None else Function(program, function)

    class FunctionManager:
        def getFunctions(self, forward=True):
            rows = program.functions()
            return JavaIterator(wrap(f) for f in (rows if forward else reversed(rows)))

        def getFunctionAt(self, address):
            return wrap(program.function_at(_offset(address)))

        def getFunctionContaining(self, address):
            return wrap(program.function_containing(_offset(address)))

        def getFunctionCount(self):
            return len(program.functions())

    class Listing:
        def getInstructionAt(self, address):
            instruction = program.instruction_at(_offset(address))
            return None if instruction is None else Instruction(instruction)

        def getInstructions(self, body, forward=True):
            if not isinstance(body, AddressSet):
                unsupported("Listing.getInstructions over anything but a function body")
            function = program.function_containing(body.getMinAddress().getOffset())
            rows = [Instruction(i) for i in program.instructions(function.start)] if function else []
            return JavaIterator(rows if forward else reversed(rows))

        def getFunctions(self, forward=True):
            return manager.getFunctions(forward)

    class Memory:
        def getBlocks(self):
            return [MemoryBlock(s) for s in program.mapped_sections()]

        def getBlock(self, key):
            if isinstance(key, str):
                return next((b for b in self.getBlocks() if b.getName() == key), None)
            return next((b for b in self.getBlocks() if b.contains(key)), None)

        def contains(self, address):
            return self.getBlock(address) is not None

    class ReferenceManager:
        def getReferencesTo(self, address):
            return JavaIterator(Reference(x) for x in program.xrefs_to(_offset(address)))

        def getReferencesFrom(self, address):
            return [Reference(x) for x in program.xrefs_from(_offset(address))]

    manager, listing, memory, references = FunctionManager(), Listing(), Memory(), ReferenceManager()

    class Program:
        def getName(self):
            if program.binary is None:
                unsupported("program name without --binary")
            return os.path.basename(program.binary)

        def getExecutablePath(self):
            if program.binary is None:
                unsupported("executable path without --binary")
            return os.path.abspath(program.binary)

        def getImageBase(self):
            return Address(program.image_base)

        def getMinAddress(self):
            return Address(min(s.start for s in program.mapped_sections()))

        def getMaxAddress(self):
            return Address(max(s.end for s in program.mapped_sections()) - 1)

        def getFunctionManager(self):
            return manager

        def getListing(self):
            return listing

        def getMemory(self):
            return memory

        def getReferenceManager(self):
            return references

        def getLanguageID(self):
            unsupported("getLanguageID: the host does not report the SLEIGH language id")

    current = Program()
    monitor = ConsoleTaskMonitor()

    def read_signed(address, length):
        data = program.read(_offset(address), length)
        if data is None:
            raise ProtocolError("unmapped", f"MemoryAccessException at {Address(_offset(address))}")
        return data

    def get_int(size):
        def read(address):
            value = program.read_int(_offset(address), size, signed=True)
            if value is None:
                raise ProtocolError("unmapped", f"MemoryAccessException at {Address(_offset(address))}")
            return value
        return read

    def get_function_after(value):
        start = value.getEntryPoint().getOffset() if isinstance(value, Function) else _offset(value)
        return wrap(next((f for f in program.functions() if f.start > start), None))

    def get_function_before(value):
        start = value.getEntryPoint().getOffset() if isinstance(value, Function) else _offset(value)
        return wrap(next((f for f in reversed(program.functions()) if f.start < start), None))

    def get_symbol_name(name):
        address = program.address_of(name)
        return None if address is None else Address(address)

    flat = {
        "currentProgram": current,
        "currentAddress": None,
        "monitor": monitor,
        # Ghidra parses an address string as hexadecimal, with or without 0x.
        "toAddr": lambda value: Address(int(value, 16) if isinstance(value, str) else int(value)),
        "getCurrentProgram": lambda: current,
        "getFirstFunction": lambda: wrap(next(iter(program.functions()), None)),
        "getLastFunction": lambda: wrap(next(reversed(program.functions()), None)),
        "getFunctionAt": manager.getFunctionAt,
        "getFunctionContaining": manager.getFunctionContaining,
        "getFunctionAfter": get_function_after,
        "getFunctionBefore": get_function_before,
        "getGlobalFunctions": lambda name: [wrap(f) for f in program.functions_named(name)],
        "getInstructionAt": listing.getInstructionAt,
        "getReferencesTo": lambda address: [Reference(x) for x in program.xrefs_to(_offset(address))],
        "getReferencesFrom": references.getReferencesFrom,
        "getMemoryBlocks": memory.getBlocks,
        "getMemoryBlock": memory.getBlock,
        "getBytes": lambda address, length: [b - 256 if b > 127 else b for b in read_signed(address, length)],
        "getByte": get_int(1),
        "getShort": get_int(2),
        "getInt": get_int(4),
        "getLong": get_int(8),
        "getSymbolAddress": get_symbol_name,
        "println": print,
        "printf": lambda fmt, *args: print(fmt % args if args else fmt, end=""),
    }

    class DecompInterface:
        def __init__(self):
            self._open = False

        def openProgram(self, prog):
            if prog is not current:
                unsupported("DecompInterface.openProgram on another program")
            self._open = True
            return True

        def decompileFunction(self, function, timeout_secs=0, monitor=None):
            if not self._open:
                return DecompileResults(error="Program not opened")
            try:
                return DecompileResults(code=program.decompile(function.getEntryPoint().getOffset()).code)
            except ProtocolError as exc:
                if exc.code in ("not_found", "analysis_failed"):
                    return DecompileResults(error=str(exc))
                raise

        def closeProgram(self):
            self._open = False

        def dispose(self):
            self._open = False

        def setSimplificationStyle(self, style):
            if style != "decompile":
                unsupported(f"simplification style {style!r}")
            return True

    class FlatProgramAPI:
        def __init__(self, prog=None, monitor_=None):
            if prog is not None and prog is not current:
                unsupported("FlatProgramAPI over another program")
            self.__dict__.update(flat)

    @contextmanager
    def open_program(binary_path, project_location=None, project_name=None, analyze=True, language=None,
                     compiler=None, loader=None):
        if language or compiler or loader:
            unsupported("open_program language/compiler/loader overrides")
        if program.binary is None or Path(str(binary_path)).resolve() != Path(program.binary).resolve():
            raise ProtocolError("unsupported", "open_program() must name the active binary")
        yield FlatProgramAPI()

    module("ghidra.app.decompiler", DecompInterface=DecompInterface, DecompileResults=DecompileResults)
    module("ghidra.util.task", ConsoleTaskMonitor=ConsoleTaskMonitor, TaskMonitor=TaskMonitor)
    module("ghidra.program.flatapi", FlatProgramAPI=FlatProgramAPI)
    module("pyghidra", open_program=open_program, start=lambda *a, **k: None,
           started=lambda: True)
    return dict(flat)
