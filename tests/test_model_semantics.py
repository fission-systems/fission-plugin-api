import unittest

from fission_plugin_api import ProtocolError
from fission_plugin_api.model import REFERENCE_KINDS, Program, Xref


class FakeClient:
    def __init__(self, info):
        self._info = info
        self.capabilities = frozenset()

    def info(self):
        return self._info


def program(**info):
    base = {
        "format": "ELF64",
        "arch": "x86_64",
        "bits": 64,
        "entry": "0x401000",
        "image_base": "0x400000",
    }
    base.update(info)
    return Program(FakeClient(base))


class Endianness(unittest.TestCase):
    def test_explicit_endianness_wins(self):
        self.assertEqual(program(arch="arm64", endianness="big").byteorder(), "big")
        self.assertEqual(program(arch="x86_64", endianness="big").byteorder(), "big")

    def test_arm_requires_explicit_endianness(self):
        for arch in ("arm", "arm64"):
            with self.subTest(arch=arch):
                with self.assertRaises(ProtocolError) as cm:
                    program(arch=arch).byteorder()
                self.assertEqual(cm.exception.code, "unsupported")

    def test_x86_fixed_endianness_fallback(self):
        self.assertEqual(program(arch="x86_64").byteorder(), "little")

    def test_unknown_endianness_is_refused(self):
        with self.assertRaises(ProtocolError) as cm:
            program(arch="x86_64", endianness="middle").byteorder()
        self.assertEqual(cm.exception.code, "unsupported")


class XrefOrigins(unittest.TestCase):
    def test_only_instruction_and_data_origins_are_references(self):
        for origin in ("instruction", "data"):
            xref = Xref(0x401000, 0x401006, "call", origin, None)
            self.assertTrue(Program._is_reference(xref, REFERENCE_KINDS), origin)
        for origin in ("loader_metadata", "unknown"):
            xref = Xref(0x401000, 0x401006, "call", origin, None)
            self.assertFalse(Program._is_reference(xref, REFERENCE_KINDS), origin)


if __name__ == "__main__":
    unittest.main()
