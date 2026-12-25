"""Replay wire transcripts under tests/transcripts against the reference host."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HOST = os.environ.get(
    "FISSION_PLUGIN_HOST",
    str(ROOT / "target/debug" / ("fission-plugin-host.exe" if os.name == "nt" else "fission-plugin-host")),
)
FIXTURE = str(ROOT / "fixtures/minimal.json")
TRANSCRIPTS = ROOT / "tests" / "transcripts"
IGNORE = "$ignore"


def matches(expected, actual):
    if expected == IGNORE:
        return True
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and matches(value, actual[key])
            for key, value in expected.items()
        )
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(expected) == len(actual)
            and all(matches(e, a) for e, a in zip(expected, actual))
        )
    return expected == actual


def replay(path, host=HOST, fixture=FIXTURE):
    process = subprocess.Popen(
        [host, "--fixture", fixture],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        for number, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
            if not raw.strip():
                continue
            turn = json.loads(raw)
            message = turn["send"]
            process.stdin.write(json.dumps(message) + "\n")
            process.stdin.flush()
            if "expect" not in turn:
                continue
            line = process.stdout.readline()
            if not line:
                raise AssertionError(f"{path}:{number}: host closed before responding")
            actual = json.loads(line)
            expected = turn["expect"]
            if not matches(expected, actual):
                raise AssertionError(
                    f"{path}:{number}: response mismatch\n"
                    f"  expected: {json.dumps(expected, sort_keys=True)}\n"
                    f"  actual:   {json.dumps(actual, sort_keys=True)}"
                )
    finally:
        if process.stdin and not process.stdin.closed:
            try:
                process.stdin.close()
            except OSError:
                pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        if process.stdout:
            process.stdout.close()
    if process.returncode != 0:
        raise AssertionError(f"{path}: host exited with {process.returncode}")


def analysis_transcripts():
    """The transcripts the reference host serves; it has no `debug/1`."""
    return sorted((TRANSCRIPTS / "analysis").glob("*.jsonl"))


if __name__ == "__main__":
    files = analysis_transcripts()
    for transcript in files:
        replay(transcript)
        print(f"ok {transcript.relative_to(TRANSCRIPTS)}")
    sys.exit(0 if files else 1)
