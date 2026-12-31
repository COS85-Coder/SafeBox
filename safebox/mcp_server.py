"""MCP server over stdio: newline-delimited JSON-RPC 2.0, standard library only.

The agent can start verification with safebox_commit. Approval is deliberately not a tool: only a
human at a terminal can approve and let changes out.

Besides the six original tools, four session tools are offered: safebox_run, safebox_diff,
safebox_rollback and safebox_commit. safebox_commit never writes the host: it verifies the changes
and, on PASS, points to 'safebox approve'.

'python -m safebox.mcp_server' (or the 'safebox-mcp' script) starts this server. With
--workspace it opens a session on that folder first, so a client can plug it in directly.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import ledger as L
from .errors import SafeBoxError
from .gateway import Gateway, default_home
from .policy import glob_match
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

SESSION_TOOLS = [
    _tool(
        "safebox_run",
        "Run a predefined command inside the sandboxed copy and return its stdout/stderr plus a summary of "
        "the file changes so far. There is no shell: no pipes, redirects or chaining. Profiles: "
        + " | ".join(f"{p.name}: {p.summary}" for p in PROFILES.values()),
        {
            "profile": {"type": "string", "enum": sorted(PROFILES)},
            "args": {"type": "array", "items": {"type": "string"}},
            "timeout_seconds": {"type": "integer", "minimum": 1},
        },
        ["profile"],
        destructiveHint=False,
    ),
    _tool(
        "safebox_diff",
        "Inspect the pending file changes in the sandbox: added, modified and deleted files, plus the patch. "
        "The host workspace is not touched.",
        {},
        readOnlyHint=True,
    ),
    _tool(
        "safebox_rollback",
        "Discard this session and its sandbox changes. The host workspace stays as it was.",
        {},
        destructiveHint=True,
    ),
    _tool(
        "safebox_commit",
        "Verify the sandbox changes on a clean copy. This never writes to the host. On FAIL you get the report "
        "and can keep editing; on PASS a person has to run 'safebox approve' in a terminal.",
        {},
        destructiveHint=False,
    ),
]
SESSION_NAMES = frozenset(t["name"] for t in SESSION_TOOLS)

INSTRUCTIONS = (
    "You are working on an isolated copy of the user's project. Every call returns "
    "{ok, error_code, data, diagnostics, remaining_steps}; each call costs one step. "
    "When the work is done, call safebox_commit to verify it. If verification passes, tell the user to run "
    "'safebox approve'. You cannot approve or write to the host yourself."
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
            # A list or object is simply not a supported version; answer with the newest one.
            supported = isinstance(wanted, str) and wanted in PROTOCOLS
            result = {
                "protocolVersion": wanted if supported else PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "safebox", "version": __version__},
                "instructions": INSTRUCTIONS,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": [*TOOLS, *SESSION_TOOLS]}
        elif method == "tools/call":
            name = params.get("name")
            # name must be a string first: a list or object cannot be looked up in the set of tools.
            if not isinstance(name, str):
                return _error(request_id, -32602, "tool name must be a string")
            if name not in {t["name"] for t in TOOLS} | SESSION_NAMES:
                return _error(request_id, -32602, f"Unknown tool: {name}")
            arguments = params.get("arguments", {})
            if name in SESSION_NAMES:
                envelope = self.session_tool(name, arguments)
            else:
                envelope = self.gateway.call_tool(self.task_id, name, arguments)
            result = {
                "content": [{"type": "text", "text": json.dumps(envelope, ensure_ascii=False)}],
                "structuredContent": envelope,
                "isError": not envelope["ok"],
            }
        else:
            return _error(request_id, -32601, f"Method not found: {method}")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    # -- session tools ---------------------------------------------------------

    def _envelope(self, ok, code, data, diagnostics) -> dict:
        return {
            "ok": ok,
            "error_code": code,
            "data": data,
            "diagnostics": diagnostics,
            "remaining_steps": self.gateway.ledger.get_task(self.task_id)["remaining_steps"],
        }

    def _record(self, name: str, args, envelope: dict) -> dict:
        self.gateway.ledger.append_event(
            self.task_id,
            "tool_call",
            tool=name,
            args=args if isinstance(args, dict) else {"arguments": str(args)[:200]},
            result=envelope,
            ok=envelope["ok"],
            error_code=envelope["error_code"],
        )
        return envelope

    def session_tool(self, name: str, args) -> dict:
        """The four safebox_* tools. Errors come back inside the envelope, like the original tools."""
        try:
            if not isinstance(args, dict):
                raise SafeBoxError("INVALID_ARGS", "arguments must be an object")
            if name == "safebox_run":
                return self._session_run(args)
            if args:
                raise SafeBoxError("INVALID_ARGS", f"{name} takes no arguments")
            if name == "safebox_diff":
                return self._session_diff()
            if name == "safebox_rollback":
                return self._session_rollback()
            return self._session_commit()
        except SafeBoxError as exc:
            return self._record(name, args, self._envelope(False, exc.code, exc.data, exc.message))

    def _session_run(self, args: dict) -> dict:
        run = self.gateway.call_tool(self.task_id, "run_command", args)
        data = dict(run["data"]) if isinstance(run["data"], dict) else {"result": run["data"]}
        try:
            view = self.gateway.peek_diff(self.task_id)  # costs no extra step
        except SafeBoxError:
            view = None
        if view is not None:
            data["changes"] = self._summary_view(view)
            data["changed_files"] = len(view["diff"]["changes"])
        else:
            data["changes"] = None
        return self._record("safebox_run", args, self._envelope(run["ok"], run["error_code"], data, run["diagnostics"]))

    def _session_diff(self) -> dict:
        diff = self.gateway.call_tool(self.task_id, "get_diff", {})
        return self._record("safebox_diff", {}, diff)

    def _session_rollback(self) -> dict:
        state = self.gateway.ledger.get_task(self.task_id)["state"]
        restored = self.gateway.rollback(self.task_id)
        data = {"task_id": self.task_id, "previous_state": state, "state": L.ROLLED_BACK, "restored": restored}
        envelope = self._envelope(True, None, data, "session discarded; the host workspace was not changed by it")
        return self._record("safebox_rollback", {}, envelope)

    def _session_commit(self) -> dict:
        approve = f"safebox approve {self.task_id}"
        try:
            if self.gateway.ledger.get_task(self.task_id)["state"] == L.AWAITING_APPROVAL:
                # Already verified: verify() only accepts RUNNING, so re-check the candidate instead.
                view = self.gateway.review(self.task_id)
                result = {"verdict": "PASS", "tree_hash": view["tree_hash"], "changes": view["diff"]["changes"]}
                extra = {"conflicts": view["conflicts"], "unsafe_host_paths": view["unsafe_host_paths"]}
            else:
                result = self.gateway.verify(self.task_id, spend_step=True)
                extra = {"report": _short_report(result["report"])}
        except SafeBoxError:
            raise  # session_tool turns it into an envelope (NO_CHANGES, BUSY, INVALID_STATE, ...)
        except Exception as exc:
            envelope = self._envelope(False, "INTERNAL_ERROR", None, f"{type(exc).__name__}: {exc}")
            return self._record("safebox_commit", {}, envelope)

        verdict = result["verdict"]
        data = {
            "committed": False,
            "task_id": self.task_id,
            "state": self.gateway.ledger.get_task(self.task_id)["state"],
            "verdict": verdict,
            "tree_hash": result["tree_hash"],
            "changes": [{"path": c["path"], "action": c["action"]} for c in result["changes"]],
            **extra,
        }
        if verdict == "PASS":
            data["next"] = [approve]
            envelope = self._envelope(
                True, None, data,
                f"Verification passed. Nothing was written yet: ask the user to run '{approve}' in a terminal.",
            )
        elif verdict == "FAIL":
            envelope = self._envelope(
                False, "VERIFICATION_FAIL", data,
                "Verification failed and nothing was written. The task is RUNNING again: "
                "read data.report, fix the problem, then call safebox_commit again.",
            )
        else:
            envelope = self._envelope(
                False, "VERIFICATION_ERROR", data,
                "The checks could not run, so this is not a pass. Tell the user what data.report.error says.",
            )
        return self._record("safebox_commit", {}, envelope)

    @staticmethod
    def _summary_view(view: dict) -> dict:
        diff = view["diff"]
        return {
            "added": diff["added"],
            "modified": diff["modified"],
            "deleted": diff["deleted"],
            "binary": diff["binary"],
            "not_committed": view["suppressed"],
            "unsafe": view["unsafe"],
            "warnings": view["warnings"],
        }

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


REPORT_TAIL = 4000


def _short_report(report: dict) -> dict:
    """Keep the end of each output stream; the ledger still has the full report."""
    checks = []
    for check in report.get("checks", []):
        item = dict(check)
        for stream in ("stdout", "stderr"):
            if len(item.get(stream) or "") > REPORT_TAIL:
                item[stream] = item[stream][-REPORT_TAIL:]
                item["truncated"] = True
        checks.append(item)
    return {**report, "checks": checks}


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _protect_key(pattern: str) -> str:
    return pattern.replace("\\", "/").rstrip("/").lower()


def _check_reuse(gw: Gateway, task_id: str, protect) -> None:
    """Refuse to reuse a session that does not already protect everything --protect asks for."""
    if not protect:
        return
    existing = [p for p in gw.ledger.get_task(task_id)["config"].get("protected", []) if isinstance(p, str)]
    known = {_protect_key(p) for p in existing}
    missing = [p for p in protect if _protect_key(p) not in known and glob_match(_protect_key(p), existing) is None]
    if missing:
        raise SafeBoxError(
            "SESSION_CONFIG_MISMATCH",
            f"running session {task_id} does not protect {', '.join(missing)}; it was left unchanged. "
            "Pass --new to start a separate session with these --protect paths, or drop them to reuse this one",
        )


def _open_session(gw: Gateway, args) -> str:
    """Pick the task to serve, or start one on --workspace."""
    if args.task:
        task = gw.ledger.get_task(args.task)
        if task["state"] != L.RUNNING:
            raise SafeBoxError("INVALID_STATE", f"task is {task['state']}; only a RUNNING task can be served")
        return task["id"]
    if args.workspace:
        root = gw._workspace_root(args.workspace)
        running = [
            t["id"]
            for t in gw.ledger.list_tasks()
            if t["state"] == L.RUNNING and Path(t["workspace"]) == root and t["adapter"] == args.adapter
        ]
        if len(running) == 1 and not args.new:
            _check_reuse(gw, running[0], args.protect)
            return running[0]
        return gw.init_task(
            root,
            checks=[{"profile": "python-test"}],
            adapter=args.adapter,
            protected=args.protect,
        )
    running = [t["id"] for t in gw.ledger.list_tasks() if t["state"] == L.RUNNING]
    if len(running) != 1:
        raise SafeBoxError(
            "TASK_AMBIGUOUS",
            f"{len(running)} running tasks; pass --task ID or --workspace PATH",
        )
    return running[0]


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(
        prog="safebox-mcp",
        description="SafeBox MCP server over stdio (JSON-RPC 2.0, one message per line).",
    )
    parser.add_argument("--home", default=str(default_home()), help="data folder, default ~/.safebox")
    parser.add_argument("--task", help="serve this task")
    parser.add_argument("--workspace", help="project folder; opens a session on it (reuses a running one)")
    parser.add_argument("--adapter", choices=("docker", "local"), default="docker")
    parser.add_argument("--protect", action="append", default=[], help="path the agent may not change")
    parser.add_argument("--new", action="store_true", help="always start a new session for --workspace")
    args = parser.parse_args(argv)
    if args.task and args.workspace:
        parser.error("use either --task or --workspace")
    gw = Gateway(Path(args.home))
    try:
        gw.recover()
        try:
            task_id = _open_session(gw, args)
        except SafeBoxError as exc:
            print(f"safebox-mcp: {exc}", file=sys.stderr)
            return 2
        task = gw.ledger.get_task(task_id)
        print(f"safebox-mcp: serving task {task_id} ({task['adapter']}) on stdio", file=sys.stderr)
        if task["adapter"] == "local":
            print(
                "safebox-mcp: local adapter is a copied folder, not a security boundary; use docker for untrusted code",
                file=sys.stderr,
            )
        print(
            f"safebox-mcp: the AI can start verification with safebox_commit; changes reach the project only after a human runs 'safebox approve {task_id}'",
            file=sys.stderr,
        )
        McpServer(gw, task_id).serve()
        return 0
    finally:
        gw.close()


if __name__ == "__main__":
    sys.exit(main())
