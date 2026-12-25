"""Hold the debug/1 JSON Schema and transcripts together."""
import json
from pathlib import Path
import unittest

from schema_check import UnsupportedKeyword, errors

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "schemas" / "debug" / "1" / "debug.schema.json"
TRANSCRIPTS = ROOT / "tests" / "transcripts" / "debug"
# Belong to the protocol, not to the namespace.
NOT_IN_NAMESPACE = {"hello", "$/shutdown"}


def turns():
    for path in sorted(TRANSCRIPTS.glob("*.jsonl")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                yield f"{path.name}:{number}", json.loads(line)


class DebugSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.defs = json.loads(SCHEMA.read_text(encoding="utf-8"))["$defs"]

    def check(self, name, value):
        return errors({"$ref": f"#/$defs/{name}"}, value, self.defs)

    def test_every_method_has_a_transcript_turn_and_a_schema(self):
        params = {name.removesuffix(".params") for name in self.defs if name.endswith(".params")}
        results = {name.removesuffix(".result") for name in self.defs if name.endswith(".result")}
        self.assertEqual(params, results)
        answered = {
            turn["send"]["method"]
            for _, turn in turns()
            if "send" in turn and "result" in turn.get("expect", {})
        }
        self.assertEqual(params, answered - NOT_IN_NAMESPACE)

    def test_the_schema_accepts_every_transcript_turn(self):
        checked = 0
        for where, turn in turns():
            send, expect = turn.get("send"), turn.get("expect", {})
            with self.subTest(turn=where):
                if send is None:
                    self.assertEqual(expect["method"], "debug.stopped")
                    self.assertEqual(self.check("Stop", expect["params"]), [])
                    checked += 1
                    continue
                method = send["method"]
                if method in NOT_IN_NAMESPACE:
                    continue
                # A request the provider refuses as invalid need not match.
                if expect.get("error", {}).get("code") != "invalid_params":
                    self.assertEqual(self.check(f"{method}.params", send.get("params", {})), [])
                if "result" in expect:
                    self.assertEqual(self.check(f"{method}.result", expect["result"]), [])
                checked += 1
        self.assertGreater(checked, 0, "no transcript turns found")

    def test_only_a_stop_that_ends_the_session_may_omit_where_it_is(self):
        self.assertEqual(self.check("Stop", {"reason": "exited", "exit_code": 0}), [])
        self.assertEqual(self.check("Stop", {"reason": "detached"}), [])
        self.assertNotEqual(self.check("Stop", {"reason": "step"}), [])
        self.assertNotEqual(self.check("Stop", {"reason": "step", "context": 1}), [])
        self.assertNotEqual(self.check("Stop", {"reason": "nap", "context": 1, "pc": "0x1"}), [])

    def test_the_schema_rejects_a_bad_address(self):
        self.assertEqual(self.check("Address", "0xab"), [])
        for spelling in ["0X10", "10", "0xAB", "0x01", "0x10\n"]:
            with self.subTest(spelling=spelling):
                self.assertNotEqual(self.check("Address", spelling), [])


class SchemaCheck(unittest.TestCase):
    def test_the_validator_refuses_a_keyword_it_does_not_implement(self):
        with self.assertRaises(UnsupportedKeyword):
            errors({"type": "string", "maxLength": 1}, "ab", {})

    def test_the_validator_tells_booleans_from_integers(self):
        self.assertNotEqual(errors({"type": "integer"}, True, {}), [])
        self.assertNotEqual(errors({"const": True}, 1, {}), [])
        self.assertNotEqual(errors({"enum": [0, 1]}, True, {}), [])


if __name__ == "__main__":
    unittest.main()
