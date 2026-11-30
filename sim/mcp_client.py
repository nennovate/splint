"""An agent app's side of a host's connector, as apps speak MCP over plain HTTP: one JSON-RPC message in
each POST, and one JSON answer, with no session.

`App(url, key)` speaks MCP 2025-06-18, which starts with `initialize` and then says it's ready.
`App(url, key, NEW)` speaks 2026-07-28, which starts with `server/discover` and names its version and
capabilities in every request's `_meta`, with the headers that version adds.
"""

import itertools
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import Message

OLD = "2025-06-18"
NEW = "2026-07-28"
CLIENT = {"name": "sim", "version": "1"}
# Past a held wait's 25 seconds, so a wait that answers late shows as a failed check.
TIMEOUT = 40


def parsed(content: bytes, kind: str) -> dict:
    """An answer's JSON, or the last event's when it came as a stream, or its words as `raw`."""
    if kind.startswith("text/event-stream"):
        events = [line.removeprefix("data:").strip() for line in content.decode().splitlines() if line.startswith("data:")]
        content = (events[-1] if events else "").encode()
    try:
        return json.loads(content or b"{}")
    except ValueError:
        return {"raw": content.decode(errors="replace")}


def post(url: str, body: object, headers: dict[str, str], method: str = "POST") -> tuple[int, Message, dict]:
    """The answer's status, its headers and its JSON."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    for name, value in headers.items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.status, response.headers, parsed(response.read(), response.headers.get("Content-Type", ""))
    except urllib.error.HTTPError as error:
        return error.code, error.headers, parsed(error.read(), error.headers.get("Content-Type", ""))


@dataclass
class Called:
    """A tool's call over the connector: the HTTP status, its text block's JSON, or the whole answer
    when there's no result, whether the result is marked as an error, and its embedded files."""

    status: int
    json: dict
    is_error: bool = False
    files: list[dict] = field(default_factory=list)


class App:
    def __init__(self, url: str, key: str | None = None, version: str = OLD, headers: dict[str, str] | None = None) -> None:
        self.url, self.key, self.version = url, key, version
        self.extra = headers or {}
        self.ids = itertools.count(1)

    def headers(self, method: str, name: str | None = None) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **self.extra}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        if method != "initialize":
            headers["MCP-Protocol-Version"] = self.version
        if self.version >= NEW:
            headers["Mcp-Method"] = method
            if name:
                headers["Mcp-Name"] = name
        return headers

    def request(self, method: str, params: dict | None = None, name: str | None = None) -> tuple[int, Message, dict]:
        params = dict(params or {})
        if self.version >= NEW:
            params["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": self.version,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": CLIENT,
            }
        message = {"jsonrpc": "2.0", "id": next(self.ids), "method": method, "params": params}
        return post(self.url, message, self.headers(method, name))

    def start(self) -> dict:
        """What the host says of itself as an app connects, its instructions among it."""
        if self.version >= NEW:
            status, _, answer = self.request("server/discover")
            return answer.get("result", {}) if status == 200 else {}
        status, _, answer = self.request("initialize", {"protocolVersion": self.version, "capabilities": {}, "clientInfo": CLIENT})
        if status != 200:
            return {}
        post(self.url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, self.headers("notifications/initialized"))
        return answer.get("result", {})

    def tools(self) -> list[dict]:
        status, _, answer = self.request("tools/list")
        return answer.get("result", {}).get("tools", []) if status == 200 else []

    def call(self, name: str, arguments: dict | None = None) -> Called:
        status, _, answer = self.request("tools/call", {"name": name, "arguments": arguments or {}}, name)
        result = answer.get("result")
        if status != 200 or not isinstance(result, dict):
            return Called(status, answer)
        content = result.get("content", [])
        texts = [block.get("text", "") for block in content if block.get("type") == "text"]
        files = [block.get("resource", {}) for block in content if block.get("type") == "resource"]
        return Called(status, parsed((texts[0] if texts else "").encode(), ""), bool(result.get("isError")), files)
