# Plugin compatibility corpus

`corpus/manifest.json` lists scripts run through the compatibility profiles and
records their observable outcome. The initial corpus is a first-party baseline
of the repository examples; external entries are added under the same schema
only when their source, license and upstream revision can be recorded.

## Entry fields

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | stable unique identifier |
| `origin` | yes | `first-party` or `third-party` |
| `source` | yes | repository URL for the script or plugin |
| `upstream_url` | third-party | upstream project URL |
| `license` | yes | script/plugin license, e.g. `Apache-2.0` |
| `revision` | yes | upstream revision or commit tested |
| `profile` | yes | compatibility profile (`ida`, `binaryninja`, `ghidra`, `angr`, `r2`) |
| `script` | yes | path relative to repository root, or absolute path |
| `fixture` | yes | fixture path relative to repository root |
| `capabilities` | recommended | protocol methods exercised |
| `args` | no | extra script arguments |
| `timeout_seconds` | no | per-entry timeout, default 60 |
| `expected` | yes | `{"outcome": "...", "stdout_contains": "..."}` |

## Running

```sh
python3 corpus/run_corpus.py
python3 corpus/run_corpus.py --json
PYTHONPATH=python python3 -m unittest discover -s tests -p 'test_plugin_corpus.py' -v
```

Outcomes are reported separately as `pass`, `mismatch`, `unsupported`, `crash`,
`timeout` and `infrastructure_failure`. Counts never omit failures from the
denominator. External plugins are never downloaded or executed automatically by
the workspace; an entry is run only when explicitly listed in the manifest and
its script is already present locally.
