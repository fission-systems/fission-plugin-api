"""Experimental Python client; no third-party dependencies."""
import json
import subprocess

VERSION_V0 = 0
VERSION_V1 = 1
DEFAULT_MAX_FRAME_BYTES = 1 << 20

#: Error codes defined by protocol v0 and v1. Callers tolerate newer codes by
#: treating them as `backend`; the original code stays in `raw_code`.
KNOWN_ERROR_CODES = frozenset({
    "version_mismatch", "invalid_params", "unmapped", "not_found",
    "analysis_failed", "timeout", "unsupported", "backend", "transport",
    "cancelled", "permission_denied", "resource_exhausted", "bad_state",
    "target",
})


class ProtocolError(RuntimeError):
    def __init__(self, code, message, data=None, raw_code=None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data
        self.raw_code = raw_code or code


class Client:
    def __init__(self, command, protocol=VERSION_V1):
        self.command = command
        self.process = None
        self.next_id = 0
        self.notifications = []
        self.namespaces = []
        self._limits = None
        self._max_frame_bytes = DEFAULT_MAX_FRAME_BYTES
        self._session_ready = False
        if protocol not in (VERSION_V0, VERSION_V1):
            raise ValueError(f"unsupported protocol version {protocol}")
        self._start(protocol)
        try:
            if protocol == VERSION_V1:
                try:
                    hello = self._request("hello", self._hello_params())
                except ProtocolError as exc:
                    if exc.code != "version_mismatch":
                        raise
                    self._terminate()
                    self._start(VERSION_V0)
                    hello = self._request("hello", {})
                else:
                    self._session_ready = True
                    self.namespaces = hello.get("namespaces", [])
                    self._limits = hello.get("limits")
                    legacy = dict(hello)
                    legacy.setdefault("backend", hello.get("peer", {}).get("name"))
                    hello = legacy
            else:
                hello = self._request("hello", {})
            self.hello = hello
            self.backend = hello.get("backend")
            self.capabilities = frozenset(hello["capabilities"])
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _hello_params():
        return {
            "protocol": {"min": VERSION_V1, "max": VERSION_V1},
            "peer": {"name": "fission-plugin-api-python", "version": "0.1.0"},
            "wants": [{"namespace": "analysis", "versions": [VERSION_V1]}],
            "offers": [],
            "limits": {"max_frame_bytes": DEFAULT_MAX_FRAME_BYTES, "max_in_flight": 1},
        }

    def _start(self, protocol):
        self.protocol = protocol
        self.next_id = 0
        self.notifications = []
        self._session_ready = False
        self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, encoding="utf-8")

    def _terminate(self):
        if self.process is None:
            return
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        finally:
            if self.process.stdout:
                self.process.stdout.close()
            self.process = None

    @staticmethod
    def _error(error):
        raw = error.get("code", "backend")
        code = raw if raw in KNOWN_ERROR_CODES else "backend"
        return ProtocolError(code, error.get("message", ""), data=error.get("data"), raw_code=raw)

    def _request(self, method, params):
        ident = self.next_id
        self.next_id += 1
        request = json.dumps(dict(version=self.protocol, id=ident, method=method, params=params))
        try:
            self.process.stdin.write(request + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise ProtocolError("transport", str(exc)) from exc
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise ProtocolError("transport", "host closed its output")
            if len(line.encode("utf-8")) > self._max_frame_bytes + 1:
                raise ProtocolError("resource_exhausted", "frame exceeds max_frame_bytes")
            try:
                response = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ProtocolError("transport", f"malformed response: {exc}") from exc
            if "method" in response and "id" not in response:
                if self.protocol != VERSION_V1:
                    raise ProtocolError("transport", "v0 peer sent a notification")
                if response.get("version") != VERSION_V1:
                    raise ProtocolError("transport", "notification version mismatch")
                self.notifications.append(response)
                continue
            if response.get("id") != ident:
                raise ProtocolError("transport", "response mismatch")
            if response.get("version") != self.protocol:
                error = response.get("error")
                if isinstance(error, dict) and error.get("code") == "version_mismatch":
                    raise self._error(error)
                raise ProtocolError("transport", "response mismatch")
            if "error" in response:
                raise self._error(response["error"])
            return response["result"]

    def call(self, method, **params):
        return self._request(method, params)

    def require(self, capability):
        if capability not in self.capabilities:
            raise ProtocolError("unsupported", capability)

    def require_namespace(self, name, version=1):
        if self.protocol == VERSION_V0:
            if name == "analysis" and version == VERSION_V1:
                return {"name": name, "version": version, "methods": sorted(self.capabilities)}
            raise ProtocolError("unsupported", f"{name}/{version}")
        for namespace in self.namespaces:
            if namespace.get("name") == name and namespace.get("version") == version:
                return namespace
        raise ProtocolError("unsupported", f"{name}/{version}")

    def shutdown(self):
        if self.process is not None and self.protocol == VERSION_V1 and self._session_ready:
            return self._request("$/shutdown", {})
        return {}

    def _get(self, capability, **params):
        self.require(capability)
        return self._request(capability, params)

    def functions(self):
        return self._get("functions.list")

    def read(self, address, size):
        return bytes(self._get("memory.read", address=hex(address), size=size))

    def info(self):
        return self._get("binary.info")

    def sections(self):
        return self._get("sections.list")

    def imports(self):
        return self._get("imports.list")

    def exports(self):
        return self._get("exports.list")

    def strings(self):
        return self._get("strings.list")

    def disasm_function(self, address):
        return self._get("disasm.function", address=hex(address))

    def disasm_range(self, address, count):
        return self._get("disasm.range", address=hex(address), count=count)

    def decompile(self, address):
        return self._get("decompile.function", address=hex(address))

    def xrefs_to(self, address):
        return self._get("xrefs.to", address=hex(address))

    def xrefs_from(self, address):
        return self._get("xrefs.from", address=hex(address))

    def close(self):
        if self.process is None:
            return
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        except (BrokenPipeError, OSError):
            pass
        finally:
            if self.process.stdout:
                self.process.stdout.close()
            self.process = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
