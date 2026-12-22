import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "corpus" / "run_corpus.py"


class PluginCorpus(unittest.TestCase):
    def test_manifest_and_runner(self):
        report = subprocess.run(
            [sys.executable, str(RUNNER), "--json"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(report.returncode, 0, report.stderr or report.stdout)
        data = json.loads(report.stdout)
        self.assertGreaterEqual(data["total"], 3)
        self.assertEqual(data["violations"], [])
        self.assertEqual(sum(data["counts"].values()), data["total"])
        for result in data["results"]:
            self.assertTrue(result["matched"], result)
            self.assertEqual(result["outcome"], "pass", result)

    def test_manifest_has_license_and_source_for_every_entry(self):
        manifest = json.loads((ROOT / "corpus" / "manifest.json").read_text())
        for entry in manifest["entries"]:
            self.assertTrue(entry["source"])
            self.assertTrue(entry["license"])
            self.assertTrue(entry["revision"])


if __name__ == "__main__":
    unittest.main()
