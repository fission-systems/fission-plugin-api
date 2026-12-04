"""radare2 r2pipe subset: `r2pipe.open(path)`, `cmd`, `cmdj`, `quit`.

A fixed set of commands is answered; any other command raises unsupported
(r2pipe itself would print an error and return an empty string, which a
script cannot tell from an empty answer). Supported:

    aa aaa aaaa       no-op: Fission analyses on demand
    e scr.*           no-op: display settings
    s [addr]          seek / print the seek
    ij                core.file, core.format, bin.arch, bin.bits, bin.baddr
    aflj  aflc        functions
    afij              the function containing the seek
    iSj iij iEj       sections, imports, exports
    izj izzj          strings in mapped sections / in the whole file
    pdfj  pif         disassembly of the function at the seek
    pdj N  pi N       N instructions from the seek
    pxj N  p8 N       N bytes from the seek
    pdg  pdd          decompile the function at the seek
    axtj  axfj        references to / from the seek
    q                 quit

Every command takes a trailing `@ addr` (hex, decimal or a name). `@@`
iterators, `;` command chains and pipes are not parsed.

Differences that are inherent, not bugs:
- Function names are Fission's (`main`, `sub_401000`, `FUN_0x401000`), not
  radare2 flags (`sym.main`, `fcn.00401000`). `@ sym.main` and
  `@ fcn.00401000` are still accepted as addresses.
- Disassembly is Fission's syntax; `pdg`/`pdd` print Fission's pseudocode.
- JSON rows carry the fields listed per command; fields radare2 derives from
  its own analysis (nbbs, cc, opcode types, string encodings) are absent.
"""
import json
import re
from pathlib import Path

from .. import ProtocolError
from . import module, unsupported

#: Fission architecture name -> radare2 asm.arch.
_ARCH = {"x86": "x86", "x86_64": "x86", "arm": "arm", "arm64": "arm"}
_XREF_TYPE = {"call": "CALL", "jump": "CODE", "conditional_jump": "CODE",
              "data_read": "DATA", "data_write": "DATA", "string_ref": "STRN"}
_COMMAND = re.compile(r"^(?P<name>[A-Za-z?][A-Za-z0-9?]*)(?:\s+(?P<arg>[^@]*?))?\s*(?:@\s*(?P<at>[^@\s][^@]*?))?\s*$")


def _perm(section):
    return "-" + ("r" if section.readable else "-") + ("w" if section.writable else "-") + \
        ("x" if section.executable else "-")


class R2:
    def __init__(self, program, filename):
        self._program = program
        self._filename = filename
        self._seek = program.entry if program.has("binary.info") and program.entry is not None else 0
        self._open = True

    # -- addressing -----------------------------------------------------------

    def _address(self, text):
        text = text.strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", text):
            return int(text, 16)
        if re.fullmatch(r"[0-9]+", text):
            return int(text)
        match = re.fullmatch(r"fcn\.([0-9a-fA-F]+)", text)
        if match:
            return int(match.group(1), 16)
        name = text[4:] if text.startswith("sym.") else text
        address = self._program.address_of(name)
        if address is None:
            raise ProtocolError("not_found", f"cannot resolve {text!r}")
        return address

    def _count(self, arg, command):
        if not arg or not re.fullmatch(r"[0-9]+", arg.strip()):
            unsupported(f"{command} needs a decimal count")
        return int(arg)

    def _function(self, at):
        function = self._program.function_containing(at)
        if function is None:
            raise ProtocolError("not_found", f"no function at {at:#x}")
        return function

    # -- rows -----------------------------------------------------------------

    @staticmethod
    def _function_row(f):
        return {"offset": f.start, "addr": f.start, "name": f.name, "size": f.size}

    @staticmethod
    def _op_row(i):
        return {"offset": i.address, "addr": i.address, "size": i.size, "bytes": i.bytes.hex(),
                "disasm": i.text}

    def _xref_row(self, x, direction):
        row = {"from": x.source, "to": x.target, "type": _XREF_TYPE[x.kind]}
        if direction == "to" and x.function is not None:
            function = self._program.function_at(x.function)
            row["fcn_addr"] = x.function
            if function:
                row["fcn_name"] = function.name
        return row

    def _strings(self, whole_file):
        rows = []
        for i, s in enumerate(self._program.strings()):
            if s.address is None and not whole_file:
                continue
            row = {"ordinal": i, "paddr": s.file_offset, "length": len(s.value), "section": s.section,
                   "string": s.value}
            if s.address is not None:
                row["vaddr"] = s.address
            rows.append(row)
        return rows

    # -- dispatch -------------------------------------------------------------

    def _run(self, command):
        if not self._open:
            raise ProtocolError("transport", "r2pipe is closed")
        command = command.strip()
        if "@@" in command or ";" in command or "|" in command or "~" in command:
            unsupported(f"r2 command syntax in {command!r}")
        if command.startswith("e "):
            if re.fullmatch(r"e\s+scr\.[a-z.]+\s*=\s*\S+", command):
                return ""
            unsupported(f"r2 config {command!r}")
        match = _COMMAND.match(command)
        if not match:
            unsupported(f"r2 command {command!r}")
        name, arg = match.group("name"), (match.group("arg") or "").strip()
        at = self._address(match.group("at")) if match.group("at") else self._seek
        p = self._program

        if name in ("aa", "aaa", "aaaa") and not arg:
            return ""
        if name == "q":
            self.quit()
            return ""
        if name == "s":
            if arg:
                self._seek = self._address(arg)
                return ""
            return f"{at:#x}\n"
        if name == "ij":
            info = p.info()
            if info["arch"] not in _ARCH:
                unsupported(f"radare2 arch name for {info['arch']}")
            return {"core": {"file": self._filename, "format": info["format"].lower()},
                    "bin": {"arch": _ARCH[info["arch"]], "bits": info["bits"], "baddr": p.image_base}}
        if name == "aflj":
            return [self._function_row(f) for f in p.functions()]
        if name == "aflc":
            return f"{len(p.functions())}\n"
        if name == "afij":
            return [self._function_row(self._function(at))]
        if name == "iSj":
            return [{"name": s.name, "size": s.file_size, "vsize": s.size, "perm": _perm(s),
                     "paddr": s.file_offset, "vaddr": s.start} for s in p.sections()]
        if name == "iij":
            return [{"ordinal": i, "name": s.name, "plt": s.address, "type": "FUNC" if s.kind == "code" else "OBJ",
                     "libname": s.library} for i, s in enumerate(p.imports())]
        if name == "iEj":
            return [{"name": s.name, "vaddr": s.address, "type": "FUNC" if s.kind == "code" else "OBJ"}
                    for s in p.exports()]
        if name in ("izj", "izzj"):
            return self._strings(whole_file=name == "izzj")
        if name in ("pdfj", "pif"):
            function = self._function(at)
            ops = p.instructions(function.start)
            if name == "pif":
                return "".join(i.text + "\n" for i in ops)
            return {"name": function.name, "addr": function.start, "size": function.size,
                    "ops": [self._op_row(i) for i in ops]}
        if name in ("pdj", "pi"):
            ops = p.disassemble(at, self._count(arg, name))
            return [self._op_row(i) for i in ops] if name == "pdj" else "".join(i.text + "\n" for i in ops)
        if name in ("pxj", "p8"):
            data = p.read(at, self._count(arg, name))
            if data is None:
                raise ProtocolError("unmapped", f"{at:#x} is not wholly mapped")
            return list(data) if name == "pxj" else data.hex() + "\n"
        if name in ("pdg", "pdd") and not arg:
            return p.decompile(self._function(at).start).code
        if name == "axtj":
            return [self._xref_row(x, "to") for x in p.xrefs_to(at)]
        if name == "axfj":
            return [self._xref_row(x, "from") for x in p.xrefs_from(at)]
        unsupported(f"r2 command {command!r}")

    def cmd(self, command, **kwargs):
        result = self._run(command)
        return result if isinstance(result, str) else json.dumps(result) + "\n"

    def cmdj(self, command, **kwargs):
        result = self._run(command)
        if isinstance(result, str):
            # r2pipe returns None when the output is not JSON.
            return None
        return result

    def quit(self):
        self._open = False


def install(program):
    program.dummy_name = lambda address: f"fcn.{address:08x}"
    def open_(filename=None, flags=None, radare2home=None):
        if flags:
            unexpected = [f for f in flags if f not in ("-2", "-q")]
            if unexpected:
                unsupported(f"r2pipe.open flags {unexpected}")
        if filename is None or filename == "":
            filename = program.binary
        elif program.binary is None or Path(str(filename)).resolve() != Path(program.binary).resolve():
            raise ProtocolError("unsupported", "r2pipe.open() must name the active binary")
        return R2(program, filename)

    module("r2pipe", open=open_)
    return {}
