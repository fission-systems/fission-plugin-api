"""IDAPython (IDA 9 unified 64-bit API) subset.

Modules: idautils, idc, ida_bytes, ida_funcs, ida_segment, ida_name,
ida_xref, ida_hexrays, ida_ida, ida_nalt, and idaapi as their union. There is
no ida_kernwin / UI module: a script that imports one fails at import time.

Differences that are inherent, not bugs:
- Disassembly text is Fission's syntax, not IDA's.
- ida_hexrays.decompile returns Fission's pseudocode as text; there is no
  ctree or microcode, and `cfunc.body` / `get_pseudocode` are absent.
- Xrefs come from Fission's index. Ordinary-flow references (fl_F) are not
  in it, so CodeRefsTo/CodeRefsFrom with flow=True are refused.
"""
import os

from .. import ProtocolError
from . import module, unsupported

BADADDR = (1 << 64) - 1

# ida_xref reference types (IDA SDK xref.hpp).
dr_O, dr_W, dr_R = 1, 2, 3
fl_CF, fl_CN, fl_JF, fl_JN, fl_F = 16, 17, 18, 19, 21
XREF_ALL, XREF_FAR, XREF_DATA = 0, 1, 2
_XREF_TYPE = {"call": fl_CN, "jump": fl_JN, "conditional_jump": fl_JN,
              "data_read": dr_R, "data_write": dr_W, "string_ref": dr_O}

# Segment permissions (segment.hpp).
SEGPERM_EXEC, SEGPERM_WRITE, SEGPERM_READ = 1, 2, 4


class func_t:
    def __init__(self, function):
        self.start_ea = function.start
        self.end_ea = function.end

    def size(self):
        return self.end_ea - self.start_ea

    def __contains__(self, ea):
        return self.start_ea <= ea < self.end_ea

    def __eq__(self, other):
        return isinstance(other, func_t) and (self.start_ea, self.end_ea) == (other.start_ea, other.end_ea)

    def __hash__(self):
        return hash((self.start_ea, self.end_ea))

    def __repr__(self):
        return f"<func_t {self.start_ea:#x}-{self.end_ea:#x}>"


class segment_t:
    def __init__(self, section):
        self.start_ea = section.start
        self.end_ea = section.end
        self.name = section.name
        self.perm = ((SEGPERM_READ if section.readable else 0) | (SEGPERM_WRITE if section.writable else 0)
                     | (SEGPERM_EXEC if section.executable else 0))

    def size(self):
        return self.end_ea - self.start_ea

    def __repr__(self):
        return f"<segment_t {self.name} {self.start_ea:#x}-{self.end_ea:#x}>"


class xrefblk_t:
    """What idautils.XrefsTo / XrefsFrom yield."""

    def __init__(self, xref):
        self.frm = xref.source
        self.to = xref.target
        self.type = _XREF_TYPE[xref.kind]
        self.iscode = xref.is_code
        self.user = False


class string_item:
    """What idautils.Strings() yields: `ea`, `length`, `str(item)`."""

    def __init__(self, string):
        self.ea = string.address
        self.length = len(string.value)
        self.strtype = 0
        self._value = string.value

    def __str__(self):
        return self._value

    def __repr__(self):
        return f"<string {self.ea:#x} {self._value!r}>"


class DecompilationFailure(Exception):
    pass


class cfunc_t:
    def __init__(self, decompiled):
        self.entry_ea = decompiled.address
        self._code = decompiled.code

    def __str__(self):
        return self._code


def install(program):
    program.dummy_name = lambda address: f"sub_{address:X}"
    def segments():
        return [segment_t(s) for s in program.mapped_sections()]

    def getseg(ea):
        return next((s for s in segments() if s.start_ea <= ea < s.end_ea), None)

    def get_func(ea):
        function = program.function_containing(ea)
        return func_t(function) if function else None

    def get_func_name(ea):
        function = program.function_containing(ea)
        return function.name if function else ""

    def get_name(ea, *flags):
        return program.name_at(ea) or ""

    def get_name_ea(_from, name):
        address = program.address_of(name)
        return BADADDR if address is None else address

    def get_bytes(ea, size, *flags):
        return program.read(ea, size)

    def reader(size):
        def read(ea):
            value = program.read_int(ea, size)
            # IDA reads an unloaded byte as all ones.
            return (1 << (8 * size)) - 1 if value is None else value
        return read

    def disasm_line(ea, *flags):
        instruction = program.instruction_at(ea)
        return instruction.text if instruction else ""

    def print_insn_mnem(ea):
        instruction = program.instruction_at(ea)
        return instruction.mnemonic if instruction else ""

    def get_item_size(ea):
        instruction = program.instruction_at(ea)
        return instruction.size if instruction else 1

    def is_mapped(ea):
        return getseg(ea) is not None

    def Functions(start=None, end=None):
        return (f.start for f in program.functions()
                if (start is None or f.start >= start) and (end is None or f.start < end))

    def FuncItems(ea):
        if program.function_containing(ea) is None:
            return iter(())
        return (i.address for i in program.instructions(ea))

    def Segments():
        return (s.start_ea for s in segments())

    def Strings(*args, **kwargs):
        if args or kwargs:
            unsupported("idautils.Strings options")
        return [string_item(s) for s in program.strings() if s.address is not None]

    def XrefsTo(ea, flags=XREF_ALL):
        kinds = {"data_read", "data_write", "string_ref"} if flags == XREF_DATA else None
        rows = program.xrefs_to(ea) if kinds is None else program.xrefs_to(ea, kinds)
        return (xrefblk_t(x) for x in rows)

    def XrefsFrom(ea, flags=XREF_ALL):
        kinds = {"data_read", "data_write", "string_ref"} if flags == XREF_DATA else None
        rows = program.xrefs_from(ea) if kinds is None else program.xrefs_from(ea, kinds)
        return (xrefblk_t(x) for x in rows)

    def no_flow(flow, name):
        if flow:
            unsupported(f"{name} with flow=True: ordinary-flow references are not in Fission's index")

    def CodeRefsTo(ea, flow):
        no_flow(flow, "CodeRefsTo")
        return (x.source for x in program.xrefs_to(ea) if x.is_code)

    def CodeRefsFrom(ea, flow):
        no_flow(flow, "CodeRefsFrom")
        return (x.target for x in program.xrefs_from(ea) if x.is_code)

    def DataRefsTo(ea):
        return (x.source for x in program.xrefs_to(ea) if not x.is_code)

    def DataRefsFrom(ea):
        return (x.target for x in program.xrefs_from(ea) if not x.is_code)

    def decompile(ea, *args, **kwargs):
        if args or kwargs:
            unsupported("ida_hexrays.decompile options")
        try:
            return cfunc_t(program.decompile(ea))
        except ProtocolError as exc:
            if exc.code in ("not_found", "analysis_failed"):
                raise DecompilationFailure(str(exc)) from exc
            raise

    def init_hexrays_plugin(*args):
        return program.has("decompile.function")

    def procname():
        arch = program.arch
        if arch in ("x86", "x86_64"):
            return "metapc"
        if arch in ("arm", "arm64"):
            return "ARM"
        unsupported(f"IDA processor module name for {arch}")

    def input_path():
        if program.binary is None:
            unsupported("input file path without --binary")
        return os.path.abspath(program.binary)

    def entry_or_bad():
        entry = program.entry
        return BADADDR if entry is None else entry

    def min_ea():
        return min((s.start_ea for s in segments()), default=BADADDR)

    def max_ea():
        return max((s.end_ea for s in segments()), default=BADADDR)

    xref_consts = dict(dr_O=dr_O, dr_W=dr_W, dr_R=dr_R, fl_CF=fl_CF, fl_CN=fl_CN, fl_JF=fl_JF, fl_JN=fl_JN,
                       fl_F=fl_F, XREF_ALL=XREF_ALL, XREF_FAR=XREF_FAR, XREF_DATA=XREF_DATA)
    seg_consts = dict(SEGPERM_EXEC=SEGPERM_EXEC, SEGPERM_WRITE=SEGPERM_WRITE, SEGPERM_READ=SEGPERM_READ)
    get_segm_name = lambda seg, *flags: seg.name if seg else ""  # noqa: E731

    namespaces = {
        "idautils": dict(Functions=Functions, FuncItems=FuncItems, Segments=Segments, Strings=Strings,
                         XrefsTo=XrefsTo, XrefsFrom=XrefsFrom, CodeRefsTo=CodeRefsTo, CodeRefsFrom=CodeRefsFrom,
                         DataRefsTo=DataRefsTo, DataRefsFrom=DataRefsFrom),
        "idc": dict(BADADDR=BADADDR, get_func_name=get_func_name, get_name=get_name,
                    get_name_ea_simple=lambda name: get_name_ea(BADADDR, name),
                    get_bytes=get_bytes, get_wide_byte=reader(1), get_wide_word=reader(2),
                    get_wide_dword=reader(4), get_qword=reader(8), GetDisasm=disasm_line,
                    generate_disasm_line=disasm_line, print_insn_mnem=print_insn_mnem, get_item_size=get_item_size,
                    get_segm_name=lambda ea: get_segm_name(getseg(ea)),
                    get_segm_start=lambda ea: getseg(ea).start_ea if getseg(ea) else BADADDR,
                    get_segm_end=lambda ea: getseg(ea).end_ea if getseg(ea) else BADADDR,
                    get_inf_attr=lambda attr: unsupported("idc.get_inf_attr; use ida_ida.inf_get_*"),
                    get_screen_ea=lambda: unsupported("get_screen_ea: there is no UI cursor")),
        "ida_bytes": dict(get_bytes=get_bytes, get_byte=reader(1), get_word=reader(2), get_dword=reader(4),
                          get_qword=reader(8), is_mapped=is_mapped, is_loaded=is_mapped, get_item_size=get_item_size),
        "ida_funcs": dict(func_t=func_t, get_func=get_func, get_func_qty=lambda: len(program.functions()),
                          getn_func=lambda n: func_t(program.functions()[n])
                          if 0 <= n < len(program.functions()) else None),
        "ida_segment": dict(segment_t=segment_t, getseg=getseg, get_segm_qty=lambda: len(segments()),
                            getnseg=lambda n: segments()[n] if 0 <= n < len(segments()) else None,
                            get_segm_by_name=lambda name: next((s for s in segments() if s.name == name), None),
                            get_segm_name=get_segm_name, **seg_consts),
        "ida_name": dict(get_name=get_name, get_name_ea=get_name_ea),
        "ida_xref": dict(xrefblk_t=xrefblk_t, **xref_consts),
        "ida_hexrays": dict(decompile=decompile, init_hexrays_plugin=init_hexrays_plugin,
                            DecompilationFailure=DecompilationFailure, cfunc_t=cfunc_t),
        "ida_ida": dict(inf_get_min_ea=min_ea, inf_get_max_ea=max_ea, inf_is_64bit=lambda: program.bits == 64,
                        inf_is_32bit_exactly=lambda: program.bits == 32, inf_get_procname=procname,
                        inf_get_start_ea=entry_or_bad),
        "ida_nalt": dict(get_input_file_path=input_path,
                         get_root_filename=lambda: os.path.basename(input_path()),
                         get_imagebase=lambda: program.image_base),
    }
    for name, attrs in namespaces.items():
        module(name, **attrs)
    union = {}
    for name in ("ida_bytes", "ida_funcs", "ida_segment", "ida_name", "ida_xref", "ida_hexrays", "ida_ida",
                 "ida_nalt"):
        union.update(namespaces[name])
    union["BADADDR"] = BADADDR
    module("idaapi", **union)
    return {}
