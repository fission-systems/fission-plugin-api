import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from fission_plugin_api import Client, ProtocolError

ROOT = Path(__file__).resolve().parents[1]
HOST = os.environ.get("FISSION_PLUGIN_HOST", str(ROOT / "target/debug" / ("fission-plugin-host.exe" if os.name == "nt" else "fission-plugin-host")))
FIXTURE = str(ROOT / "fixtures/minimal.json")
BARE = str(ROOT / "fixtures/bare.json")
EDIT_METHODS = {"edit.begin", "edit.set_name", "edit.set_annotation", "edit.set_type",
                "edit.commit", "edit.rollback", "edit.snapshot"}
ALL = {"functions.list", "memory.read", "binary.info", "sections.list", "imports.list", "exports.list",
       "strings.list", "disasm.function", "disasm.range", "decompile.function", "xrefs.to", "xrefs.from",
       "analysis.page"} | EDIT_METHODS


def run_script(profile, source, fixture=FIXTURE, examples=None):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "python"), FISSION_PLUGIN_HOST=HOST)
    with tempfile.TemporaryDirectory() as tmp:
        script = examples or Path(tmp) / "script.py"
        if examples is None:
            script.write_text(textwrap.dedent(source))
        return subprocess.run([sys.executable, "-m", "fission_plugin_api", "--fixture", fixture,
                               "--profile", profile, str(script)], env=env, text=True, capture_output=True)


class Host(unittest.TestCase):
    def test_methods(self):
        with Client([HOST, "--fixture", FIXTURE]) as client:
            self.assertEqual(client.hello["backend"], "fixture")
            self.assertEqual(set(client.capabilities), ALL)
            functions = client.functions()
            self.assertEqual([f["name"] for f in functions], ["main", "helper", "sub_401007"])
            self.assertEqual([f["name_is_generic"] for f in functions], [False, False, True])
            self.assertEqual(client.read(0x401000, 2), bytes([232, 1]))
            self.assertEqual(client.info()["entry"], "0x401000")
            listing = client.disasm_function(0x401003)
            self.assertEqual(listing["function"]["name"], "main")
            self.assertEqual([i["text"] for i in listing["instructions"]], ["call 0x401006", "ret"])
            self.assertEqual([i["address"] for i in client.disasm_range(0x401005, 2)], ["0x401005", "0x401006"])
            self.assertEqual(client.decompile(0x401000)["code"].splitlines()[0], "void main(void)")
            self.assertEqual([x["from"] for x in client.xrefs_to(0x401006)], ["0x401000"])
            self.assertEqual([x["to"] for x in client.xrefs_from(0x401000)], ["0x401006", "0x401000"])
            for method, params, code in [
                ("memory.read", {"address": "0x401009", "size": 4}, "unmapped"),
                ("memory.read", {"address": "0x401000", "size": 1048577}, "invalid_params"),
                ("memory.read", {"address": "401000", "size": 1}, "invalid_params"),
                ("decompile.function", {"address": "0x401006"}, "analysis_failed"),
                ("decompile.function", {"address": "0x500000"}, "not_found"),
                ("disasm.function", {"address": "0x500000"}, "not_found"),
                ("disasm.range", {"address": "0x401001", "count": 1}, "not_found"),
                ("disasm.range", {"address": "0x401000", "count": 4097}, "invalid_params"),
                ("analysis.fake", {}, "unsupported"),
            ]:
                with self.subTest(method=method, params=params):
                    with self.assertRaises(ProtocolError) as cm:
                        client.call(method, **params)
                    self.assertEqual(cm.exception.code, code)

    def test_a_fixture_advertises_only_what_it_holds(self):
        with Client([HOST, "--fixture", BARE]) as client:
            self.assertEqual(set(client.capabilities),
                             {"functions.list", "memory.read", "analysis.page"} | EDIT_METHODS)
            with self.assertRaises(ProtocolError) as cm:
                client.call("binary.info")
            self.assertEqual(cm.exception.code, "unsupported")
            with self.assertRaises(ProtocolError) as cm:
                client.decompile(0x401000)
            self.assertEqual(cm.exception.code, "unsupported")


class GenericNames(unittest.TestCase):
    """A generated name is replaced by the tool's own placeholder whether the
    engine says so (`name_is_generic`) or, like Fission v0.6.0, leaves it
    blank; a real symbol that merely looks generated is kept."""

    def test_blank_flagged_and_lookalike(self):
        import json
        fixture = json.loads(Path(FIXTURE).read_text())
        fixture["functions"] = [
            {"address": "0x401000", "name": "sub_401000", "size": 6},
            {"address": "0x401006", "name": "", "size": 1},
            {"address": "0x401007", "name": "sub_401007", "size": 1, "name_is_generic": True},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text(json.dumps(fixture))
            for profile, script, expected in [
                ("ghidra", "print([f.getName() for f in currentProgram.getFunctionManager().getFunctions(True)])",
                 "['sub_401000', 'FUN_00401006', 'FUN_00401007']"),
                ("r2", "import r2pipe\nprint([f['name'] for f in r2pipe.open().cmdj('aflj')])",
                 "['sub_401000', 'fcn.00401006', 'fcn.00401007']"),
                ("ida", "import idautils, idc\nprint([idc.get_func_name(ea) for ea in idautils.Functions()])",
                 "['sub_401000', 'sub_401006', 'sub_401007']"),
            ]:
                with self.subTest(profile=profile):
                    out = run_script(profile, script, str(path))
                    self.assertEqual(out.returncode, 0, out.stderr)
                    self.assertEqual(out.stdout.strip(), expected)


class Profiles(unittest.TestCase):
    def check(self, profile, source, expected):
        out = run_script(profile, source)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.splitlines(), expected)

    def test_examples(self):
        for profile, script, fixture, expected in [
            ("ida", "ida_functions.py", BARE, "0x401000 main"),
            ("binaryninja", "bn_functions.py", BARE, "0x401002 helper"),
            ("ghidra", "ghidra_functions.py", BARE, "401000 main"),
        ]:
            with self.subTest(profile=profile):
                out = run_script(profile, None, fixture, ROOT / "examples" / script)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertIn(expected, out.stdout)

    def test_ida(self):
        self.check("ida", """
            import idautils, idc, ida_bytes, ida_funcs, ida_hexrays, ida_ida, ida_segment, idaapi
            print([hex(ea) for ea in idautils.Functions()])
            print(idc.get_func_name(0x401003), idc.get_func_name(0x401007), repr(idc.get_func_name(0x500000)))
            print([hex(ea) for ea in idautils.FuncItems(0x401000)], idc.GetDisasm(0x401000))
            print([(hex(x.frm), x.type, x.iscode) for x in idautils.XrefsTo(0x401006)])
            print([hex(x.frm) for x in idautils.XrefsTo(0x401008)], [hex(a) for a in idautils.CodeRefsTo(0x401006, 0)])
            print([(hex(s.ea), str(s)) for s in idautils.Strings()])
            print(ida_bytes.get_bytes(0x401009, 4), hex(idc.get_wide_dword(0x401001)), hex(ida_bytes.get_byte(0x500000)))
            print(ida_funcs.get_func(0x401003), ida_funcs.get_func_qty(), ida_segment.get_segm_qty(),
                  idc.get_segm_name(0x401009), ida_ida.inf_get_procname(), ida_ida.inf_is_64bit())
            print(ida_hexrays.init_hexrays_plugin(), str(ida_hexrays.decompile(0x401002)).splitlines()[0])
            try:
                ida_hexrays.decompile(0x401006)
            except ida_hexrays.DecompilationFailure as exc:
                print("failure", exc)
            try:
                idautils.CodeRefsTo(0x401006, 1)
            except Exception as exc:
                print(type(exc).__name__, exc.code)
            print(idaapi.BADADDR == idc.BADADDR == 2**64 - 1, hex(idc.get_name_ea_simple("helper")))
        """, [
            "['0x401000', '0x401006', '0x401007']",
            "main sub_401007 ''",
            "['0x401000', '0x401005'] call 0x401006",
            "[('0x401000', 17, True)]",
            "[] ['0x401000']",
            "[('0x401008', 'hi')]",
            "None 0x1 0xff",
            "<func_t 0x401000-0x401006> 3 2 .rodata metapc True",
            "True void main(void)",
            "failure analysis_failed: the fixture has no code for this function",
            "ProtocolError unsupported",
            "True 0x401006",
        ])

    def test_binaryninja(self):
        self.check("binaryninja", """
            print(bv.arch.name, bv.address_size, hex(bv.entry_point), hex(bv.start), hex(bv.end))
            print([(f.name, f.total_bytes) for f in bv.functions])
            main = bv.get_function_at(0x401000)
            print([f.name for f in main.callees], [f.name for f in bv.get_function_at(0x401006).callers])
            print([hex(r.address) for r in bv.get_code_refs(0x401006)], bv.get_code_refs(0x401006)[0].function.name)
            print(bv.read(0x401000, 1), bv.read(0x500000, 1), bv.get_disassembly(0x401005))
            print(sorted(bv.sections), [str(s) for s in bv.strings])
            print([f.name for f in bv.get_functions_containing(0x401003)], bv.get_symbol_at(0x401006).name)
            try:
                main.hlil
            except Exception as exc:
                print(exc.code)
        """, [
            "x86_64 8 0x401000 0x401000 0x40100b",
            "[('main', 6), ('helper', 1), ('sub_401007', 1)]",
            "['helper'] ['main']",
            "['0x401000'] main",
            "b'\\xe8' b'' ret",
            "['.rodata', '.text'] ['hi']",
            "['main'] helper",
            "unsupported",
        ])

    def test_ghidra(self):
        self.check("ghidra", """
            from ghidra.app.decompiler import DecompInterface
            from ghidra.util.task import ConsoleTaskMonitor
            fm = currentProgram.getFunctionManager()
            it = fm.getFunctions(True)
            names = []
            while it.hasNext():
                names.append(it.next().getName())
            print(names, fm.getFunctionCount(), fm.getFunctionContaining(toAddr("401003")).getName())
            main = getFunctionAt(toAddr(0x401000))
            print(main.getBody().getNumAddresses(), [f.getName() for f in main.getCalledFunctions(monitor)])
            print([str(r) for r in getReferencesTo(toAddr(0x401006))])
            print(getInstructionAt(toAddr(0x401000)), getBytes(toAddr(0x401000), 2), getInt(toAddr(0x401001)))
            print([b.getName() for b in getMemoryBlocks()], getFunctionAfter(main).getName())
            decomp = DecompInterface()
            decomp.openProgram(currentProgram)
            result = decomp.decompileFunction(main, 30, ConsoleTaskMonitor())
            print(result.decompileCompleted(), result.getDecompiledFunction().getC().splitlines()[0])
            failed = decomp.decompileFunction(getFunctionAt(toAddr(0x401006)), 30, monitor)
            print(failed.decompileCompleted(), failed.getErrorMessage())
        """, [
            "['main', 'helper', 'FUN_00401007'] 3 main",
            "6 ['helper']",
            "['From: 401000 To: 401006 Type: UNCONDITIONAL_CALL']",
            "call 0x401006 [-24, 1] 1",
            "['.text', '.rodata'] helper",
            "True void main(void)",
            "False analysis_failed: the fixture has no code for this function",
        ])

    def test_angr(self):
        # The fixture has no binary path, so Project() is refused: the same
        # rule as for a path that is not the active binary.
        out = run_script("angr", """
            import angr
            try:
                angr.Project("/bin/true", auto_load_libs=False)
            except Exception as exc:
                print(exc.code)
        """)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.split(), ["unsupported"])

    def test_r2(self):
        self.check("r2", """
            import r2pipe
            r2 = r2pipe.open()
            r2.cmd("aaa")
            print(r2.cmd("s"), end="")
            print([(f["name"], f["size"]) for f in r2.cmdj("aflj")], r2.cmd("aflc"), end="")
            print(r2.cmdj("ij")["bin"])
            print([op["disasm"] for op in r2.cmdj("pdfj @ main")["ops"]], r2.cmd("pi 1 @ fcn.00401007"), end="")
            print(r2.cmdj("axtj @ sym.helper"), r2.cmdj("pxj 2 @ 0x401000"), r2.cmd("p8 2 @ 4198400"), end="")
            print([s["string"] for s in r2.cmdj("izj")], [s["string"] for s in r2.cmdj("izzj")])
            print([(s["name"], s["perm"]) for s in r2.cmdj("iSj")], r2.cmdj("iEj"))
            print(r2.cmd("pdg @ main").splitlines()[0], r2.cmdj("pdg @ main"))
            r2.cmd("s 0x401006")
            print(r2.cmdj("afij")[0]["name"])
            for bad in ("afl", "pdf @@ fcn.*", "e asm.syntax=att", "pdg @ helper"):
                try:
                    r2.cmd(bad)
                except Exception as exc:
                    print(bad, exc.code)
        """, [
            "0x401000",
            "[('main', 6), ('helper', 1), ('fcn.00401007', 1)] 3",
            "{'arch': 'x86', 'bits': 64, 'baddr': 4194304}",
            "['call 0x401006', 'ret'] ret",
            "[{'from': 4198400, 'to': 4198406, 'type': 'CALL', 'fcn_addr': 4198400, 'fcn_name': 'main'}] [232, 1] e801",
            "['hi'] ['@8', 'hi']",
            "[('.text', '-r-x'), ('.rodata', '-r--'), ('.comment', '----')] "
            "[{'name': 'main', 'vaddr': 4198400, 'type': 'FUNC'}]",
            "void main(void) None",
            "helper",
            "afl unsupported",
            "pdf @@ fcn.* unsupported",
            "e asm.syntax=att unsupported",
            "pdg @ helper analysis_failed",
        ])


if __name__ == "__main__":
    unittest.main()
