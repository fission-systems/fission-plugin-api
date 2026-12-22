"""Parity with a real Fission CLI: the published contract and the live output.

Runs only when FISSION_CLI names a fission_cli executable (CI downloads the
release pinned in fission.pin.json). Fission pins the same fields from its own
side in crates/fission-cli/tests/integration/plugin_api_contract_cli.rs.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest
from fission_plugin_api import Client, ProtocolError

ROOT = Path(__file__).resolve().parents[1]
HOST = os.environ.get("FISSION_PLUGIN_HOST", str(ROOT / "target/debug" / ("fission-plugin-host.exe" if os.name == "nt" else "fission-plugin-host")))
CLI = os.environ.get("FISSION_CLI")
# Any executable the CLI can load; the CLI itself is always at hand.
TARGET = os.environ.get("FISSION_CONTRACT_TARGET", CLI)
PIN = json.loads((ROOT / "crates/fission-plugin-host" / "fission.pin.json").read_text())
CANONICAL = re.compile(r"^0x(0|[1-9a-f][0-9a-f]*)$")
CAPABILITIES = {"functions.list", "memory.read", "binary.info", "sections.list", "imports.list", "exports.list",
                "strings.list", "disasm.function", "disasm.range", "decompile.function", "xrefs.to", "xrefs.from",
                "analysis.page"}


def cli_json(*args):
    out = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=600)
    return json.loads(out.stdout)


@unittest.skipUnless(CLI, "set FISSION_CLI to a fission_cli executable")
class PublishedContract(unittest.TestCase):
    """The schemas the CLI publishes still describe what the host reads."""

    def payload(self, command):
        schema = cli_json("schema", command)
        self.assertEqual(schema["properties"]["contract"]["const"], PIN["contract"])
        return schema["properties"]["data"]

    def test_version_matches_pin(self):
        version = subprocess.run([CLI, "--version"], capture_output=True, text=True).stdout
        if os.environ.get("FISSION_EXPECT_PIN", "1") == "1":
            self.assertIn(PIN["release"].lstrip("v"), version)

    def test_list_rows_have_address_name_size(self):
        data = self.payload("list")
        self.assertEqual(data["type"], "array")
        row = data["items"]
        for field in ("address", "name", "size"):
            self.assertIn(field, row["required"])
        self.assertEqual(row["properties"]["address"]["type"], "string")
        self.assertEqual(row["properties"]["address"]["pattern"], "^0x[0-9a-f]+$")
        self.assertEqual(row["properties"]["name"]["type"], "string")
        self.assertIn(row["properties"]["size"]["type"], ("integer", "number"))

    def test_hex_payload_when_published(self):
        typed = cli_json("schema", "--list")["typed_data_commands"]
        if "hex" not in typed:
            self.skipTest("this Fission release publishes no hex schema")
        data = self.payload("hex")
        for field in ("address", "length", "bytes"):
            self.assertIn(field, data["required"])
        self.assertEqual(data["properties"]["bytes"]["type"], "string")


    def required(self, schema, *fields):
        for field in fields:
            self.assertIn(field, schema["required"], schema)

    def test_info_payloads(self):
        whole, sections, symbols = self.payload("info")["anyOf"][:3]
        self.required(whole, "format", "arch", "bits", "entry", "image_base")
        self.assertIn("entry_declared", whole["properties"])
        self.required(sections["items"], "name", "virtual_address", "virtual_size", "file_offset", "file_size",
                      "readable", "writable", "executable")
        self.required(symbols["items"], "address", "name", "kind", "external_library")

    def test_strings_disasm_decomp_xrefs_payloads(self):
        self.required(self.payload("strings")["oneOf"][0]["items"], "string", "file_offset", "section")
        function, window = self.payload("disasm")["oneOf"]
        self.required(function, "function", "instructions")
        self.required(function["properties"]["function"], "address")
        self.required(window["items"], "address", "bytes", "instruction")
        rows = self.payload("decomp")["anyOf"][0]["items"]
        self.required(rows, "address", "name")
        self.assertIn("code", rows["properties"])
        self.assertIn("error", rows["properties"])
        ref = self.payload("xrefs")["properties"]["refs"]["items"]
        self.required(ref, "kind", "source", "target")
        self.required(ref["properties"]["source"], "address")
        self.assertEqual(ref["properties"]["source"]["properties"]["address"]["type"], "integer")


@unittest.skipUnless(CLI, "set FISSION_CLI to a fission_cli executable")
class LiveHost(unittest.TestCase):
    """The host, driven over the wire, against the real CLI."""

    def client(self):
        return Client([HOST, "--binary", TARGET])

    def test_functions_and_reads(self):
        with self.client() as client:
            self.assertEqual(client.hello["backend"], "fission-cli")
            self.assertEqual(set(client.capabilities), CAPABILITIES)
            functions = client.functions()
            self.assertTrue(functions)
            for row in functions:
                self.assertRegex(row["address"], CANONICAL)
                self.assertIsInstance(row["name"], str)
                self.assertIsInstance(row["size"], int)
            sized = next(f for f in functions if f["size"] >= 4)
            start = int(sized["address"], 16)
            self.assertEqual(len(client.read(start, 4)), 4)
            self.assertEqual(client.read(start, 0), b"")

    def test_analysis_methods(self):
        with self.client() as client:
            info = client.info()
            self.assertIn(info["bits"], (16, 32, 64))
            self.assertRegex(info["image_base"], CANONICAL)
            self.assertTrue(info["entry"] is None or CANONICAL.match(info["entry"]))
            sections = client.sections()
            self.assertTrue(any(s["executable"] for s in sections))
            for row in client.imports() + client.exports():
                self.assertRegex(row["address"], CANONICAL)
            for row in client.strings():
                self.assertTrue(row["address"] is None or CANONICAL.match(row["address"]))

            sized = next(f for f in client.functions() if f["size"] >= 4)
            start = int(sized["address"], 16)
            listing = client.disasm_function(start + 1)
            self.assertEqual(listing["function"], sized)
            first = listing["instructions"][0]
            self.assertEqual(first["address"], sized["address"])
            self.assertTrue(first["bytes"] and first["text"])
            self.assertEqual(client.disasm_range(start, 1), [first])
            with self.assertRaises(ProtocolError) as cm:
                client.decompile(0xffffffffff000000)
            self.assertEqual(cm.exception.code, "not_found")
            for row in client.xrefs_from(int(first["address"], 16)) + client.xrefs_to(start):
                self.assertRegex(row["from"], CANONICAL)
                self.assertIn(row["origin"], ("instruction", "data", "loader_metadata", "unknown"))

    def test_decompile_one_function(self):
        with self.client() as client:
            sized = next(f for f in client.functions() if f["size"] >= 4)
            try:
                code = client.decompile(int(sized["address"], 16))
            except ProtocolError as exc:
                # A function Fission cannot decompile is a valid answer;
                # anything else is a contract failure.
                self.assertEqual(exc.code, "analysis_failed", exc)
            else:
                self.assertEqual(code["address"], sized["address"])
                self.assertTrue(code["code"])

    def test_unmapped_address(self):
        codes = {c["code"] for c in cli_json("schema", "--error-codes")["error_codes"]}
        expected = "unmapped" if "address_unmapped" in codes else "backend"
        with self.client() as client:
            with self.assertRaises(ProtocolError) as cm:
                client.read(0xffffffffff000000, 4)
            self.assertEqual(cm.exception.code, expected)

    def test_ida_profile_script(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "python"), FISSION_PLUGIN_HOST=HOST)
        out = subprocess.check_output([sys.executable, "-m", "fission_plugin_api",
            "--binary", TARGET, "--profile", "ida", str(ROOT / "examples" / "ida_functions.py")],
            env=env, text=True, timeout=600)
        first = out.splitlines()[0].split()
        self.assertRegex(first[0], CANONICAL)


if __name__ == "__main__":
    unittest.main()
