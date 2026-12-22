"""Run the plugin compatibility corpus and report outcomes by category."""
import argparse
import json
import os
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "corpus" / "manifest.json"
OUTCOMES = ("pass", "mismatch", "unsupported", "crash", "timeout", "infrastructure_failure")
PROTOCOL_ERROR = re.compile(r"ProtocolError: ([a-z_]+):")


def load_manifest(path=MANIFEST):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        raise ValueError("unsupported corpus schema")
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise ValueError("corpus entries must be a list")
    required = ("id", "origin", "source", "license", "revision", "profile", "script", "fixture")
    seen = set()
    for entry in entries:
        for field in required:
            if not isinstance(entry.get(field), str) or not entry[field]:
                raise ValueError(f"entry missing {field}: {entry}")
        if entry["id"] in seen:
            raise ValueError(f"duplicate corpus id {entry['id']}")
        seen.add(entry["id"])
        if entry["origin"] != "first-party":
            for field in ("upstream_url", "license", "revision"):
                if not entry.get(field):
                    raise ValueError(f"external entry {entry['id']} needs {field}")
    return entries


def classify(returncode, stdout, stderr, expected, timed_out=False):
    if timed_out:
        return "timeout"
    if returncode == 0:
        needle = expected.get("stdout_contains")
        if needle is not None and needle not in stdout:
            return "mismatch"
        return "pass"
    match = PROTOCOL_ERROR.search(stderr)
    if match:
        code = match.group(1)
        return "unsupported" if code == "unsupported" else "mismatch"
    if "Traceback" in stderr or returncode != 0:
        return "crash"
    return "mismatch"


def run_entry(entry, host=None, root=ROOT):
    env = dict(os.environ, PYTHONPATH=str(root / "python"))
    if host:
        env["FISSION_PLUGIN_HOST"] = host
    script = Path(entry["script"])
    if not script.is_absolute():
        script = root / script
    fixture = Path(entry["fixture"])
    if not fixture.is_absolute():
        fixture = root / fixture
    command = [
        sys.executable, "-m", "fission_plugin_api",
        "--fixture", str(fixture), "--profile", entry["profile"], str(script),
        *entry.get("args", []),
    ]
    timeout = entry.get("timeout_seconds", 60)
    try:
        result = subprocess.run(
            command, env=env, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {
            "id": entry["id"],
            "outcome": "timeout",
            "expected": entry.get("expected", {}).get("outcome", "pass"),
            "matched": entry.get("expected", {}).get("outcome", "pass") == "timeout",
        }
    except OSError as exc:
        return {
            "id": entry["id"],
            "outcome": "infrastructure_failure",
            "expected": entry.get("expected", {}).get("outcome", "pass"),
            "matched": False,
            "detail": str(exc),
        }
    expected = entry.get("expected", {})
    expected_outcome = expected.get("outcome", "pass")
    actual = classify(result.returncode, result.stdout, result.stderr, expected)
    detail = ""
    if actual != expected_outcome:
        detail = (result.stderr or result.stdout).strip().splitlines()[-1:] or [""]
        detail = detail[0]
    return {
        "id": entry["id"],
        "outcome": actual,
        "expected": expected_outcome,
        "matched": actual == expected_outcome,
        "detail": detail,
    }


def evaluate(entries=None, host=None, root=ROOT):
    entries = load_manifest() if entries is None else entries
    results = [run_entry(entry, host=host, root=root) for entry in entries]
    counts = Counter(result["outcome"] for result in results)
    summary = {outcome: counts.get(outcome, 0) for outcome in OUTCOMES}
    violations = [result["id"] for result in results if not result["matched"]]
    return {"total": len(results), "counts": summary, "violations": violations, "results": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit the full report as JSON")
    parser.add_argument("--host", help="fission-plugin-host executable path")
    args = parser.parse_args()
    report = evaluate(host=args.host)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for result in report["results"]:
            mark = "ok" if result["matched"] else "FAIL"
            print(f"{mark:4} {result['id']}: {result['outcome']} (expected {result['expected']})")
            if result.get("detail"):
                print(f"     {result['detail']}")
        print("summary:", report["counts"], "violations:", len(report["violations"]))
    return 1 if report["violations"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
