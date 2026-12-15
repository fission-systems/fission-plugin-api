"""A deliberately v0-only peer used to test v1 client fallback."""
import json
import sys

for line in sys.stdin:
    request = json.loads(line)
    version = request.get("version")
    ident = request.get("id")
    method = request.get("method")
    if version == 1:
        response = {"version": 0, "id": ident,
                    "error": {"code": "version_mismatch", "message": "v0 only"}}
    elif method == "hello":
        result = {"backend": "legacy-fixture", "capabilities": ["functions.list"]}
        response = {"version": 0, "id": ident, "result": result}
    elif method == "functions.list":
        response = {"version": 0, "id": ident, "result": []}
    else:
        response = {"version": 0, "id": ident,
                    "error": {"code": "unsupported", "message": method}}
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()
    if method == "$/shutdown":
        break
