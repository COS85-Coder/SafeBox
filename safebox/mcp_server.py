"""MCP server over stdio: newline-delimited JSON-RPC 2.0, standard library only.

Verify and approve are deliberately not tools. The agent can ask for a diff; only a human
at a terminal can start verification or let changes out.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .errors import SafeBoxError
from .gateway import Gateway
from .profiles import PROFILES

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE = 8 * 1024 * 1024


def _tool(name: str, description: str, properties: dict, required=(), **hints) -> dict:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(required),
            "additionalProperties": False,
        },
        "annotations": {"openWorldHint": False, **hints},
    }


_PATH = {"type": "string", "description": "Path relative to the workspace, e.g. src/app.py"}
TOOLS = [
    _tool("list_files", "List files in the sandbox, recursively.", {"path": _PATH}, readOnlyHint=True),
    _tool(
        "read_file",
        "Read a UTF-8 text file.",
        {
            "path": _PATH,
            "start_line": {"type": "integer", "minimum": 1},
            "max_lines": {"type": "integer", "minimum": 1},
        },
        ["path"],
        readOnlyHint=True,
    ),
    _tool(
        "patch_file",
        "Change one file. Give exactly one of: edits (each old text must occur exactly once; all or nothing), "
        "content (whole file, creates it if needed), or delete=true.",
        {
            "path": _PATH,
            "edits": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                    "required": ["old", "new"],
                    "additionalProperties": False,
                },
            },
            "content": {"type": "string"},
            "delete": {"type": "boolean"},
        },
        ["path"],
        destructiveHint=False,
    ),
    _tool(
        "run_command",
        "Run a predefined command. There is no shell: no pipes, redirects or chaining. Profiles: "
        + " | ".join(f"{p.name}: {p.summary}" for p in PROFILES.values()),
        {
            "profile": {"type": "string", "enum": sorted(PROFILES)},
            "args": {"type": "array", "items": {"type": "string"}},
            "timeout_seconds": {"type": "integer", "minimum": 1},
        },
        ["profile"],
        destructiveHint=False,
    ),
    _tool("get_diff", "Show everything changed since the start: patch plus file list.", {}, readOnlyHint=True),
    _tool(
        "reset_workspace",
        "Discard all sandbox changes and start over. Steps are not refunded.",
        {},
        destructiveHint=True,
    ),
]

INSTRUCTIONS = (
    "You are working on an isolated copy of the user's project. Every call returns "
    "{ok, error_code, data, diagnostics, remaining_steps}; each call costs one step. "
    "When the work is done, tell the user to run 'safebox verify' and then 'safebox approve'. "
    "You cannot commit yourself."
)


class McpServer:
    def __init__(self, gateway: Gateway, task_id: str):
        self.gateway, self.task_id = gateway, task_id

    def handle(self, message) -> dict | None:
        """Answer one decoded message; None for notifications."""
        if (
            not isinstance(message, dict)
            or message.get("jsonrpc") != "2.0"
            or not isinstance(message.get("method"), str)
        ):
            request_id = message.get("id") if isinstance(message, dict) else None
            return _error(request_id, -32600, "Invalid Request")
        if "id" not in message:
            return None
        request_id, params = message["id"], message.get("params", {})
        if not isinstance(params, dict):
            return _error(request_id, -32602, "params must be an object")
        method = message["method"]
        if method == "initialize":
            wanted = params.get("protocolVersion")
            result = {
                "protocolVersion": wanted if wanted in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "safebox", "version": __version__},
                "instructions": INSTRUCTIONS,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            if name not in {t["name"] for t in TOOLS}:
                return _error(request_id, -32602, f"Unknown tool: {name}")
            envelope = self.gateway.call_tool(self.task_id, name, params.get("arguments", {}))
            result = {
                "content": [{"type": "text", "text": json.dumps(envelope, ensure_ascii=False)}],
                "structuredContent": envelope,
                "isError": not envelope["ok"],
            }
        else:
            return _error(request_id, -32601, f"Method not found: {method}")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def serve(self, reader=None, writer=None) -> None:
        # Raw byte streams: no locale encoding and no \r\n translation on Windows.
        reader, writer = reader or sys.stdin.buffer, writer or sys.stdout.buffer
        while line := reader.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = reader.readline(MAX_LINE)
                reply = _error(None, -32600, "message too large")
            elif not line.strip():
                continue
            else:
                try:
                    message = json.loads(line)
                except (ValueError, RecursionError):
                    reply = _error(None, -32700, "Parse error")
                else:
                    try:
                        reply = self.handle(message)
                    except SafeBoxError as exc:
                        reply = _error(message.get("id"), -32603, str(exc))
            if reply is not None:
                writer.write(json.dumps(reply, ensure_ascii=False).encode("utf-8", "replace") + b"\n")
                writer.flush()


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
