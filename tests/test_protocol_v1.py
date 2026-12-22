import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from fission_plugin_api import Client, ProtocolError, VERSION_V0, VERSION_V1

ROOT = Path(__file__).resolve().parents[1]
HOST = os.environ.get(
    "FISSION_PLUGIN_HOST",
    str(ROOT / "target/debug" / ("fission-plugin-host.exe" if os.name == "nt" else "fission-plugin-host")),
)
FIXTURE = str(ROOT / "fixtures/minimal.json")


def hello_params(**overrides):
    params = {
        "protocol": {"min": 1, "max": 1},
        "peer": {"name": "test-client", "version": "0.1.0"},
        "wants": [{"namespace": "analysis", "versions": [1]}],
        "offers": [],
        "limits": {"max_frame_bytes": 1 << 20, "max_in_flight": 1},
    }
    params.update(overrides)
    return params


class RawHost:
    def __init__(self, fixture=FIXTURE):
        self.process = subprocess.Popen(
            [HOST, "--fixture", fixture],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )

    def send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def send_line(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def recv(self):
        line = self.process.stdout.readline()
        return None if not line else json.loads(line)

    def close(self):
        if self.process.stdin and not self.process.stdin.closed:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        if self.process.stdout:
            self.process.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class PythonClientV1(unittest.TestCase):
    def test_negotiates_v1_and_keeps_legacy_hello_shape(self):
        with Client([HOST, "--fixture", FIXTURE]) as client:
            self.assertEqual(client.protocol, VERSION_V1)
            self.assertEqual(client.backend, "fixture")
            self.assertEqual(client.hello["backend"], "fixture")
            self.assertEqual(client.hello["protocol"], 1)
            analysis = client.require_namespace("analysis", 1)
            self.assertIn("functions.list", analysis["methods"])
            self.assertIn("analysis.page", analysis["methods"])
            self.assertEqual(analysis["features"], {"paging": True, "max_page_items": 256})
            self.assertTrue(client.paging)
            self.assertEqual(client._limits["max_frame_bytes"], 1 << 20)
            self.assertEqual([f["name"] for f in client.functions()],
                             ["main", "helper", "sub_401007"])
            self.assertEqual(client.read(0x401000, 2), bytes([232, 1]))

    def test_v0_is_still_available_explicitly(self):
        with Client([HOST, "--fixture", FIXTURE], protocol=VERSION_V0) as client:
            self.assertEqual(client.protocol, VERSION_V0)
            self.assertEqual(client.hello["backend"], "fixture")
            self.assertNotIn("peer", client.hello)
            self.assertEqual(client.require_namespace("analysis", 1)["version"], 1)

    def test_v0_only_peer_falls_back_on_a_new_connection(self):
        with Client([sys.executable, str(ROOT / "tests" / "fake_v0_host.py")]) as client:
            self.assertEqual(client.protocol, VERSION_V0)
            self.assertEqual(client.backend, "legacy-fixture")
            self.assertEqual(client.capabilities, frozenset({"functions.list"}))
            self.assertEqual(client.functions(), [])

    def test_unknown_error_codes_are_normalized(self):
        error = Client._error({"code": "future_error", "message": "from a newer peer",
                               "data": {"detail": 1}})
        self.assertEqual(error.code, "backend")
        self.assertEqual(error.raw_code, "future_error")
        self.assertEqual(error.data, {"detail": 1})
        self.assertEqual(ProtocolError("x", "y").code, "x")


class WireV1(unittest.TestCase):
    def test_hello_analysis_and_shutdown(self):
        with RawHost() as host:
            host.send({"version": 1, "id": 0, "method": "hello", "params": hello_params()})
            hello = host.recv()
            self.assertEqual(hello["version"], 1)
            self.assertEqual(hello["id"], 0)
            self.assertEqual(hello["result"]["protocol"], 1)
            self.assertEqual(hello["result"]["peer"]["name"], "fixture")
            namespaces = hello["result"]["namespaces"]
            self.assertEqual([(n["name"], n["version"]) for n in namespaces],
                             [("analysis", 1), ("edit", 1)])
            self.assertIn("functions.list", namespaces[0]["methods"])
            self.assertEqual(hello["result"]["limits"]["max_in_flight"], 1)

            # A v1 notification has no id and gets no response.
            host.send({"version": 1, "method": "$/log",
                       "params": {"level": "info", "message": "ignored"}})
            host.send({"version": 1, "id": 1, "method": "functions.list", "params": {}})
            functions = host.recv()
            self.assertEqual(functions["id"], 1)
            self.assertEqual([f["name"] for f in functions["result"]],
                             ["main", "helper", "sub_401007"])

            host.send({"version": 1, "id": 2, "method": "$/shutdown", "params": {}})
            shutdown = host.recv()
            self.assertEqual(shutdown["result"], {})
            self.assertEqual(host.process.wait(timeout=5), 0)
            self.assertIsNone(host.recv())

    def test_v1_unknown_params_and_methods_are_errors(self):
        with RawHost() as host:
            host.send({"version": 1, "id": 0, "method": "hello", "params": hello_params()})
            host.recv()
            cases = [
                ("functions.list", {"extra": True}, "invalid_params"),
                ("memory.read", {"address": "0x401000", "size": 1, "future": 1}, "invalid_params"),
                ("memory.read", {"address": "0x401000", "size": 1}, "ok"),
                ("decompile.function", {}, "invalid_params"),
                ("analysis.fake", {}, "unsupported"),
                ("hello", hello_params(), "bad_state"),
            ]
            for ident, (method, params, expected) in enumerate(cases, start=1):
                host.send({"version": 1, "id": ident, "method": method, "params": params})
                response = host.recv()
                self.assertEqual(response["id"], ident)
                if expected == "ok":
                    self.assertEqual(response["result"], [232])
                else:
                    self.assertEqual(response["error"]["code"], expected,
                                     (method, params, response))

    def test_v1_first_request_must_be_hello(self):
        with RawHost() as host:
            host.send({"version": 1, "id": 0, "method": "functions.list", "params": {}})
            response = host.recv()
            self.assertEqual(response["version"], 1)
            self.assertEqual(response["error"]["code"], "invalid_params")
            self.assertIsNone(host.recv())
            self.assertEqual(host.process.wait(timeout=5), 0)

    def test_v1_protocol_range_mismatch_is_refused(self):
        with RawHost() as host:
            host.send({"version": 1, "id": 0, "method": "hello",
                       "params": hello_params(protocol={"min": 2, "max": 2})})
            response = host.recv()
            self.assertEqual(response["version"], 1)
            self.assertEqual(response["error"]["code"], "version_mismatch")
            self.assertIsNone(host.recv())

    def test_edit_transactions_are_atomic_and_revisioned(self):
        with Client([HOST, "--fixture", FIXTURE]) as client:
            self.assertIn("edit.begin", client.capabilities)
            begin = client.edit_begin()
            self.assertEqual(begin["base_revision"], 0)
            transaction = begin["transaction"]
            client.edit_set_name(transaction, 0x401000, "renamed")
            client.edit_set_annotation(transaction, 0x401000, "entry function")
            client.edit_set_type(transaction, 0x401000, "int (void)")
            self.assertEqual(client.functions()[0]["name"], "main")
            committed = client.edit_commit(transaction)
            self.assertEqual(committed, {"revision": 1, "changes": 3})
            self.assertEqual(client.functions()[0]["name"], "renamed")
            snapshot = client.edit_snapshot()
            self.assertEqual(snapshot["revision"], 1)
            self.assertEqual(snapshot["names"], {"0x401000": "renamed"})
            self.assertEqual(snapshot["annotations"], {"0x401000": "entry function"})
            self.assertEqual(snapshot["types"], {"0x401000": "int (void)"})

            with self.assertRaises(ProtocolError) as cm:
                client.edit_begin(base_revision=0)
            self.assertEqual(cm.exception.code, "bad_state")

            transaction = client.edit_begin(base_revision=1)["transaction"]
            client.edit_set_annotation(transaction, 0x401006, "discarded")
            client.edit_rollback(transaction)
            self.assertEqual(client.edit_snapshot()["annotations"],
                             {"0x401000": "entry function"})

            with self.assertRaises(ProtocolError) as cm:
                client.edit_set_name(transaction, 0x401000, "after rollback")
            self.assertEqual(cm.exception.code, "bad_state")

    def test_v0_session_is_unchanged(self):
        with RawHost() as host:
            host.send({"version": 0, "id": 0, "method": "hello", "params": {}})
            hello = host.recv()
            self.assertEqual(hello["version"], 0)
            self.assertEqual(hello["result"]["backend"], "fixture")
            self.assertNotIn("protocol", hello["result"])
            host.send({"version": 1, "id": 1, "method": "functions.list", "params": {}})
            mismatch = host.recv()
            self.assertEqual(mismatch["version"], 0)
            self.assertEqual(mismatch["error"]["code"], "version_mismatch")
            # The v0 session lives on.
            host.send({"version": 0, "id": 2, "method": "functions.list", "params": {}})
            functions = host.recv()
            self.assertEqual(functions["id"], 2)
            self.assertEqual(len(functions["result"]), 3)

    def test_oversized_frame_gets_resource_exhausted_and_ends_session(self):
        with RawHost() as host:
            host.send({"version": 1, "id": 0, "method": "hello", "params": hello_params()})
            host.recv()
            host.send({"version": 1, "id": 1, "method": "functions.list",
                       "params": {"pad": "x" * (1 << 20)}})
            response = host.recv()
            self.assertEqual(response["version"], 1)
            self.assertEqual(response["id"], 1)
            self.assertEqual(response["error"]["code"], "resource_exhausted")
            self.assertIsNone(host.recv())

    def test_large_analysis_list_uses_paging_within_the_frame_limit(self):
        fixture = json.loads(Path(FIXTURE).read_text())
        count = 5000
        fixture["functions"] = [
            {
                "address": hex(0x401000 + index * 16),
                "name": "f" * 220 + f"_{index}",
                "size": 16,
                "name_is_generic": False,
            }
            for index in range(count)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.json"
            path.write_text(json.dumps(fixture))
            with Client([HOST, "--fixture", str(path)]) as client:
                self.assertTrue(client.paging)
                functions = client.functions()
                self.assertEqual(len(functions), count)
                self.assertEqual(functions[0]["address"], "0x401000")
                self.assertEqual(functions[-1]["address"], hex(0x401000 + (count - 1) * 16))
                self.assertEqual(functions[-1]["name"], "f" * 220 + f"_{count - 1}")

            # The un-paged method still reports the negotiated frame limit
            # honestly instead of sending an oversized frame.
            with RawHost(str(path)) as host:
                host.send({"version": 1, "id": 0, "method": "hello", "params": hello_params()})
                host.recv()
                host.send({"version": 1, "id": 1, "method": "functions.list", "params": {}})
                response = host.recv()
                self.assertEqual(response["error"]["code"], "resource_exhausted")

    def test_paging_halves_page_size_when_a_page_is_still_too_large(self):
        fixture = json.loads(Path(FIXTURE).read_text())
        count = 20
        fixture["functions"] = [
            {
                "address": hex(0x401000 + index * 16),
                "name": "n" * 100_000 + f"_{index}",
                "size": 16,
                "name_is_generic": False,
            }
            for index in range(count)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wide.json"
            path.write_text(json.dumps(fixture))
            with Client([HOST, "--fixture", str(path)]) as client:
                functions = client.functions()
                self.assertEqual(len(functions), count)
                self.assertEqual(functions[-1]["name"], "n" * 100_000 + f"_{count - 1}")


if __name__ == "__main__":
    unittest.main()
