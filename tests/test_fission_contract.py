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
PIN = json.loads((ROOT / "fission.pin.json").read_text())
CANONICAL = re.compile(r"^0x(0|[1-9a-f][0-9a-f]*)$")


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


@unittest.skipUnless(CLI, "set FISSION_CLI to a fission_cli executable")
class LiveHost(unittest.TestCase):
    """The host, driven over the wire, against the real CLI."""

    def client(self):
        return Client([HOST, "--binary", TARGET])

    def test_functions_and_reads(self):
        with self.client() as client:
            self.assertEqual(client.hello["backend"], "fission-cli")
            self.assertEqual(sorted(client.capabilities), ["functions.list", "memory.read"])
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
