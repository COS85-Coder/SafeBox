"""SafeBox Local MCP Bridge (本地桥): MCP JSON-RPC 2.0 over stdio, optional loopback HTTP.

Any MCP client (OpenCode, Claude Code, Cursor, ...) can translate a command, submit it, and read
its status. Submitting never runs anything: an allowed command waits in pending_approval until a
person approves it locally with 'safebox bridge approve <job_id>' (or the optional Windows Tkinter
popup). There is no MCP tool that approves, so a client cannot approve itself.

HTTP mode binds 127.0.0.1 only and requires a local bearer token.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import secrets
import shutil
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .bridge_translator import MAX_COMMAND_CHARS, is_strictly_readonly, translate_command
from .errors import SafeBoxError
from .gateway import default_home
from .policy import is_redirect, normalize_rel
from .proc import run_process

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE = 1024 * 1024
OUTPUT_CAP = 64 * 1024
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
PERMISSION_MODES = ("strict", "readonly-auto", "yolo")
YOLO_WARNING = (
    "WARNING: yolo permission mode enabled — allowed commands execute automatically without local approval; "
    "use at your own risk"
)
STATUSES = ("pending_approval", "approved", "denied", "running", "completed", "failed")
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 600
JOB_ID_LEN = 12

INSTRUCTIONS = (
    "SafeBox Local MCP Bridge. translate_command is a dry run. submit_command never executes: "
    "allowed commands wait in pending_approval until a person runs 'safebox bridge approve <job_id>' "
    "on this machine. Poll get_command_status for the result. You cannot approve."
)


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


_COMMAND = {"type": "string", "minLength": 1, "maxLength": MAX_COMMAND_CHARS, "description": "Shell command"}
_SOURCE = {"type": "string", "enum": ["linux", "auto", "windows"], "default": "auto"}
_TARGET = {
    "type": "string",
    "enum": ["windows", "linux"],
    "description": "Default: windows on Windows, else linux. linux needs bash on this machine; "
    "on Windows without bash use windows",
}

BRIDGE_TOOLS = [
    _tool(
        "translate_command",
        "Dry run: translate a Linux bash command to Windows PowerShell and run the SafeBox policy "
        "pre-check. Never executes anything.",
        {"command": _COMMAND, "source_os": _SOURCE, "target_os": _TARGET},
        ["command"],
        readOnlyHint=True,
    ),
    _tool(
        "submit_command",
        "Translate (optional) and check a command against SafeBox policy. Blocked commands are rejected. "
        "Allowed commands are queued as pending_approval and return a job_id; nothing runs until a person "
        "approves it locally.",
        {
            "command": _COMMAND,
            "source_os": _SOURCE,
            "target_os": _TARGET,
            "translate": {"type": "boolean", "default": True},
            "cwd": {"type": "string", "description": "Working directory relative to the bridge workspace"},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT},
        },
        ["command"],
        destructiveHint=True,
    ),
    _tool(
        "get_command_status",
        "Status of one job: pending_approval / approved / denied / running / completed / failed, "
        "plus stdout, stderr, exit code and timestamps.",
        {"job_id": {"type": "string"}},
        ["job_id"],
        readOnlyHint=True,
    ),
    _tool(
        "list_jobs",
        "Recent bridge jobs and their statuses.",
        {"limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20}},
        readOnlyHint=True,
    ),
]
TOOL_NAMES = frozenset(t["name"] for t in BRIDGE_TOOLS)


# -- storage -----------------------------------------------------------------


def bridge_dir(home: Path | str | None = None) -> Path:
    return Path(home or default_home()).expanduser().resolve() / "bridge"


def _now() -> float:
    return round(time.time(), 3)


def _iso(ts: float | None) -> str | None:
    return None if ts is None else time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))


class JobStore:
    """One JSON file per job plus an append-only audit log, guarded by an OS file lock."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.jobs = self.root / "jobs"
        self.jobs.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.root, 0o700)

    @contextlib.contextmanager
    def lock(self, wait: float = 10.0):
        handle = open(self.root / "bridge.lock", "a+b")
        deadline = time.monotonic() + wait
        try:
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt

                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise SafeBoxError("BUSY", "本地桥正忙，请稍后再试") from None
                    time.sleep(0.05)
            yield
        finally:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()

    def _path(self, job_id: str) -> Path:
        if not isinstance(job_id, str) or len(job_id) != JOB_ID_LEN or not all(c in "0123456789abcdef" for c in job_id):
            raise SafeBoxError("JOB_NOT_FOUND", f"没有这个任务: {job_id!r}")
        return self.jobs / f"{job_id}.json"

    def save(self, job: dict) -> None:
        path = self._path(job["job_id"])
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(job, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def load(self, job_id: str) -> dict:
        path = self._path(job_id)
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise SafeBoxError("JOB_NOT_FOUND", f"没有这个任务: {job_id}") from None

    def all(self) -> list[dict]:
        jobs = []
        for path in self.jobs.glob("*.json"):
            with contextlib.suppress(OSError, ValueError):
                jobs.append(json.loads(path.read_text(encoding="utf-8")))
        return sorted(jobs, key=lambda j: (j.get("created_at", 0), j.get("seq", 0)), reverse=True)

    def audit(self, event: str, **fields) -> None:
        line = json.dumps({"at": _iso(_now()), "event": event, **fields}, ensure_ascii=False, default=str)
        with open(self.root / "audit.jsonl", "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


# -- policy ------------------------------------------------------------------


def load_bridge_config(root: Path) -> dict:
    """Optional bridge/config.json. Defaults are the strict ones."""
    config = {"auto_approve_readonly": False, "workspace": None, "popup": False}
    path = Path(root) / "config.json"
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise SafeBoxError("CONFIG_INVALID", f"bridge/config.json 读不了: {exc}") from exc
        if isinstance(data, dict):
            config.update({k: data[k] for k in config if k in data})
    config["auto_approve_readonly"] = config["auto_approve_readonly"] is True
    return config


def default_target_os() -> str:
    return "windows" if os.name == "nt" else "linux"


# -- bridge ------------------------------------------------------------------


class LocalBridge:
    def __init__(
        self,
        home: Path | str | None = None,
        workspace: Path | str | None = None,
        auto_approve_readonly: bool = False,
        permission_mode: str | None = None,
    ):
        self.root = bridge_dir(home)
        self.store = JobStore(self.root)
        self.config = load_bridge_config(self.root)
        # Set only by local serve flags or the local config file; no MCP tool or request can change it.
        if permission_mode is None:
            permission_mode = (
                "readonly-auto" if auto_approve_readonly is True or self.config["auto_approve_readonly"] else "strict"
            )
        if permission_mode not in PERMISSION_MODES:
            raise SafeBoxError("INVALID_ARGS", f"permission mode 只能是 {', '.join(PERMISSION_MODES)}")
        self.permission_mode = permission_mode
        self.auto_approve_readonly = permission_mode == "readonly-auto"
        ws = workspace or self.config.get("workspace") or os.getcwd()
        self.workspace = Path(ws).expanduser().resolve()

    def precheck(self, command, source_os="auto", target_os=None) -> dict:
        target_os = target_os or default_target_os()
        result = translate_command(command, source_os, target_os)
        blocked = result["risk_level"] == "blocked"
        result["policy"] = {
            "decision": "reject" if blocked else "require_approval",
            "allowed": not blocked,
            "reasons": [w for w in result["warnings"] if w.startswith("blocked:")],
        }
        if not blocked and self.permission_mode == "yolo":
            # yolo still respects the hard policy block above; everything else runs without a person.
            result["policy"]["decision"] = "auto_approve_yolo"
        elif (
            not blocked
            and self.auto_approve_readonly
            and result["strictly_readonly"]
            and is_strictly_readonly(command)
            and result["risk_level"] == "low"
        ):
            result["policy"]["decision"] = "auto_approve_readonly"
        return result

    def _cwd(self, cwd) -> Path:
        if cwd in (None, "", "."):
            return self.workspace
        rel = normalize_rel(cwd, allow_root=True)  # SafeBox path rules: no .., no absolute, no device names
        current = self.workspace
        for part in rel.split("/") if rel else []:
            current = current / part
            if current.exists() and is_redirect(os.lstat(current)):
                raise SafeBoxError("SYMLINK_REJECTED", f"工作目录经过链接: {cwd!r}")
        if not current.is_dir():
            raise SafeBoxError("PATH_INVALID", f"工作目录不存在: {cwd!r}")
        return current

    def translate(self, args: dict) -> dict:
        _fields(args, {"command", "source_os", "target_os"}, {"command"})
        return self.precheck(args["command"], args.get("source_os", "auto"), args.get("target_os"))

    def submit(self, args: dict, client: str = "mcp") -> dict:
        _fields(args, {"command", "source_os", "target_os", "translate", "cwd", "timeout_seconds"}, {"command"})
        do_translate = args.get("translate", True)
        if not isinstance(do_translate, bool):
            raise SafeBoxError("INVALID_ARGS", "translate 必须是 true 或 false")
        timeout = args.get("timeout_seconds", DEFAULT_TIMEOUT)
        if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
            raise SafeBoxError("INVALID_ARGS", f"timeout_seconds 必须是 1 到 {MAX_TIMEOUT} 的整数")
        target = args.get("target_os") or default_target_os()
        source = args.get("source_os", "auto")
        check = self.precheck(args["command"], source, target)
        if not do_translate:
            check = {**check, "translated_command": check["original_command"], "changes_made": []}
        cwd = self._cwd(args.get("cwd"))
        if not check["policy"]["allowed"]:
            self.store.audit(
                "rejected", client=client, command=check["original_command"], reasons=check["policy"]["reasons"]
            )
            raise SafeBoxError("POLICY_REJECTED", "SafeBox 策略拒绝了这条命令，没有排队", check)
        # Windows without bash cannot run a linux-target command later, so refuse it before queueing
        # instead of failing after the person approved it. Never re-target it to PowerShell.
        if _bash_missing_for(check["target_os"]):
            self.store.audit("rejected", client=client, command=check["original_command"], reasons=["BASH_MISSING"])
            raise SafeBoxError(
                "BASH_MISSING",
                "本机找不到 bash，无法执行 target_os 为 linux 的命令，没有排队。"
                '请把 target_os 改为 "windows" 重新提交（命令会被翻译成 PowerShell）。',
            )

        now = _now()
        job = {
            "job_id": secrets.token_hex(JOB_ID_LEN // 2),
            "status": "pending_approval",
            "client": client,
            "original_command": check["original_command"],
            "translated_command": check["translated_command"],
            "source_os": source,
            "target_os": check["target_os"],
            "risk_level": check["risk_level"],
            "warnings": check["warnings"],
            "changes_made": check["changes_made"],
            "read_only": check["read_only"],
            "cwd": str(cwd),
            "timeout_seconds": timeout,
            "created_at": now,
            "seq": time.time_ns(),
            "updated_at": now,
            "decided_at": None,
            "decided_by": None,
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "error": None,
        }
        with self.store.lock():
            self.store.save(job)
            self.store.audit("submitted", job_id=job["job_id"], client=client, risk=job["risk_level"])
        decision = check["policy"]["decision"]
        if decision in ("auto_approve_readonly", "auto_approve_yolo"):
            self._decide(job["job_id"], True, "auto-yolo" if decision == "auto_approve_yolo" else "auto-readonly")
            self.execute(job["job_id"])
        job = self.store.load(job["job_id"])
        view = public_job(job)
        view["approval_summary"] = approval_summary(job)
        view["next"] = (
            []
            if job["status"] != "pending_approval"
            else [f"safebox bridge approve {job['job_id']}", f"safebox bridge deny {job['job_id']}"]
        )
        return view

    def status(self, args: dict) -> dict:
        _fields(args, {"job_id"}, {"job_id"})
        return public_job(self.store.load(args["job_id"]))

    def list_jobs(self, args: dict) -> dict:
        _fields(args, {"limit"}, set())
        limit = args.get("limit", 20)
        if type(limit) is not int or not 1 <= limit <= 200:
            raise SafeBoxError("INVALID_ARGS", "limit 必须是 1 到 200 的整数")
        jobs = self.store.all()[:limit]
        keys = ("job_id", "status", "risk_level", "original_command", "translated_command", "created_at")
        return {"jobs": [{**{k: j.get(k) for k in keys}, "created": _iso(j.get("created_at"))} for j in jobs]}

    # human decisions ------------------------------------------------------

    permission_mode = "strict"

    def _decide(self, job_id: str, approve: bool, by: str) -> dict:
        with self.store.lock():
            job = self.store.load(job_id)
            if job["status"] != "pending_approval":
                raise SafeBoxError("BAD_STATE", f"任务 {job_id} 现在是 {job['status']}，不能再批准或拒绝")
            job["status"] = "approved" if approve else "denied"
            job["decided_at"] = job["updated_at"] = _now()
            job["decided_by"] = by
            self.store.save(job)
            self.store.audit(
                "approved" if approve else "denied",
                job_id=job_id,
                by=by,
                command=job["original_command"],
                translated_command=job["translated_command"],
                target_os=job["target_os"],
                risk_level=job["risk_level"],
                strictly_readonly=is_strictly_readonly(job["original_command"]),
                mode=self.permission_mode,
            )
        return job

    def approve(self, job_id: str, by: str = "local-human") -> dict:
        self._decide(job_id, True, by)
        return self.execute(job_id)

    def deny(self, job_id: str, by: str = "local-human") -> dict:
        return self._decide(job_id, False, by)

    def execute(self, job_id: str) -> dict:
        """Run an approved job. Refuses anything that is not in state approved."""
        with self.store.lock():
            job = self.store.load(job_id)
            if job["status"] != "approved":
                raise SafeBoxError("NOT_APPROVED", f"任务 {job_id} 是 {job['status']}，没有批准就不执行")
            # Re-check policy at execution time in case the rules changed since submission.
            level = translate_command(job["original_command"], job["source_os"], job["target_os"])["risk_level"]
            if level == "blocked":
                job["status"], job["error"] = "failed", "POLICY_REJECTED"
                job["finished_at"] = job["updated_at"] = _now()
                self.store.save(job)
                return job
            job["status"] = "running"
            job["started_at"] = job["updated_at"] = _now()
            self.store.save(job)

        try:
            argv = execution_argv(job["translated_command"], job["target_os"])
            result = run_process(argv, cwd=job["cwd"], timeout=job["timeout_seconds"], cap=OUTPUT_CAP)
            job["stdout"], job["stderr"] = result.stdout, result.stderr
            job["exit_code"] = result.exit_code
            if result.timed_out:
                job["status"], job["error"] = "failed", "TIMEOUT"
            else:
                job["status"] = "completed" if result.exit_code == 0 else "failed"
        except SafeBoxError as exc:
            job["status"], job["error"], job["stderr"] = "failed", exc.code, exc.message
        except OSError as exc:
            job["status"], job["error"], job["stderr"] = "failed", "EXEC_FAILED", str(exc)
        job["finished_at"] = job["updated_at"] = _now()
        with self.store.lock():
            self.store.save(job)
            self.store.audit("finished", job_id=job_id, status=job["status"], exit_code=job["exit_code"])
        return job


def execution_argv(command: str, target_os: str) -> list[str]:
    if target_os == "windows":
        exe = shutil.which("powershell") or shutil.which("pwsh") if os.name == "nt" else shutil.which("pwsh")
        if not exe:
            raise SafeBoxError("POWERSHELL_MISSING", "这台机器上找不到 PowerShell（powershell 或 pwsh）")
        prefix = (
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $OutputEncoding=[System.Text.Encoding]::UTF8; "
        )
        return [
            exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", prefix + command,
        ]  # fmt: skip
    bash = shutil.which("bash")
    if bash:
        return [bash, "-c", command]
    if os.name == "nt":
        # Windows has no /bin/sh. Report it; never run the approved linux command through PowerShell.
        raise SafeBoxError(
            "BASH_MISSING", '这台 Windows 上找不到 bash，无法执行 linux 命令。请改用 target_os "windows"'
        )
    return ["/bin/sh", "-c", command]


def _bash_missing_for(target_os: str) -> bool:
    """True when a linux-target command cannot run on this machine: Windows with no bash on PATH."""
    return os.name == "nt" and target_os == "linux" and shutil.which("bash") is None


def public_job(job: dict) -> dict:
    view = dict(job)
    names = {
        "created_at": "created_time",
        "updated_at": "updated_time",
        "decided_at": "decided_time",
        "started_at": "started_time",
        "finished_at": "finished_time",
    }
    for key, label in names.items():
        view[label] = _iso(job.get(key))
    return view


def approval_summary(job: dict) -> str:
    lines = [
        f"任务 {job['job_id']} 状态: {job['status']}",
        f"原始命令: {job['original_command']}",
        f"将执行 ({job['target_os']}): {job['translated_command']}",
        f"工作目录: {job['cwd']}",
        f"风险: {job['risk_level']}",
    ]
    if job["warnings"]:
        lines.append("提示: " + " | ".join(job["warnings"]))
    if job["status"] == "pending_approval":
        lines.append(
            f"等待本机人工批准: safebox bridge approve {job['job_id']}  或  safebox bridge deny {job['job_id']}"
        )
    return "\n".join(lines)


def _fields(args, allowed: set, required: set) -> None:
    if not isinstance(args, dict):
        raise SafeBoxError("INVALID_ARGS", "arguments 必须是对象")
    if extra := set(args) - allowed:
        raise SafeBoxError("INVALID_ARGS", f"未知字段: {sorted(extra)}")
    if missing := required - set(args):
        raise SafeBoxError("INVALID_ARGS", f"缺少字段: {sorted(missing)}")
    for key in ("source_os", "target_os", "cwd", "job_id"):
        if key in args and args[key] is not None and not isinstance(args[key], str):
            raise SafeBoxError("INVALID_ARGS", f"{key} 必须是字符串")


# -- JSON-RPC ----------------------------------------------------------------


def _error(request_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


class BridgeMcpServer:
    def __init__(self, bridge: LocalBridge):
        self.bridge = bridge

    def handle(self, message) -> dict | None:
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
                "protocolVersion": wanted if isinstance(wanted, str) and wanted in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "safebox-local-bridge", "version": __version__},
                "instructions": INSTRUCTIONS,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": BRIDGE_TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str):
                return _error(request_id, -32602, "tool name must be a string")
            if name not in TOOL_NAMES:
                return _error(request_id, -32602, f"Unknown tool: {name}")
            envelope = self.call(name, params.get("arguments", {}))
            result = {
                "content": [{"type": "text", "text": json.dumps(envelope, ensure_ascii=False)}],
                "structuredContent": envelope,
                "isError": not envelope["ok"],
            }
        else:
            return _error(request_id, -32601, f"Method not found: {method}")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def call(self, name: str, args) -> dict:
        handler = {
            "translate_command": self.bridge.translate,
            "submit_command": self.bridge.submit,
            "get_command_status": self.bridge.status,
            "list_jobs": self.bridge.list_jobs,
        }[name]
        try:
            return {"ok": True, "error_code": None, "data": handler(args), "diagnostics": ""}
        except SafeBoxError as exc:
            return {"ok": False, "error_code": exc.code, "data": exc.data, "diagnostics": exc.message}

    def serve(self, reader=None, writer=None) -> None:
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
                    except Exception as exc:  # never let one bad call kill the bridge
                        reply = _error(message.get("id") if isinstance(message, dict) else None, -32603, str(exc))
            if reply is not None:
                writer.write(json.dumps(reply, ensure_ascii=False).encode("utf-8", "replace") + b"\n")
                writer.flush()


# -- HTTP (loopback only, bearer token) --------------------------------------


def ensure_token(root: Path) -> str:
    path = Path(root) / "http_token"
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token + "\n")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return token


def rotate_token(root: Path) -> str:
    """Replace the HTTP bearer token with a new one. Old tokens stop working immediately."""
    path = Path(root) / "http_token"
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    return ensure_token(root)


def check_bind_host(host: str) -> str:
    if host not in LOOPBACK_HOSTS:
        raise SafeBoxError("HOST_NOT_LOOPBACK", f"HTTP 模式只允许监听 127.0.0.1 / localhost / ::1，拒绝 {host!r}")
    return "127.0.0.1" if host == "localhost" else host


def _host_header_ok(value: str | None) -> bool:
    if not value:
        return False
    host = value.split("]")[0] + "]" if value.startswith("[") else value.rsplit(":", 1)[0]
    return host.strip("[]").lower() in LOOPBACK_HOSTS


def make_http_server(server: BridgeMcpServer, host: str, port: int, token: str) -> ThreadingHTTPServer:
    host = check_bind_host(host)
    if not token or len(token) < 32:
        raise SafeBoxError("TOKEN_REQUIRED", "HTTP 模式必须有至少 32 字符的本地令牌")

    class Handler(BaseHTTPRequestHandler):
        server_version = "SafeBoxBridge/" + __version__

        def log_message(self, fmt, *args):
            print("bridge-http: " + (fmt % args), file=sys.stderr)

        def _send(self, code: int, body: dict | None) -> None:
            raw = b"" if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            if raw:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _authorized(self) -> bool:
            if not _host_header_ok(self.headers.get("Host")):
                self._send(403, {"error": "host must be loopback"})
                return False
            if self.headers.get("Origin"):
                # Browsers send Origin on cross-site requests; MCP clients do not.
                self._send(403, {"error": "browser origins are not accepted"})
                return False
            auth = self.headers.get("Authorization", "")
            given = auth[7:] if auth.startswith("Bearer ") else ""
            if not hmac.compare_digest(given.encode(), token.encode()):
                self._send(401, {"error": "missing or wrong bearer token"})
                return False
            return True

        def do_POST(self):
            if not self._authorized():
                return
            if self.path.split("?")[0] not in ("/mcp", "/messages"):
                self._send(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_LINE:
                self._send(413, {"error": "bad content length"})
                return
            try:
                message = json.loads(self.rfile.read(length))
            except ValueError:
                self._send(400, _error(None, -32700, "Parse error"))
                return
            reply = server.handle(message)
            if reply is None:
                self._send(202, None)
            else:
                self._send(200, reply)

        def do_GET(self):
            if not self._authorized():
                return
            if self.path.split("?")[0] != "/sse":
                self._send(405, {"error": "use POST /mcp"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                self.wfile.write(b"event: endpoint\ndata: /messages\n\n")
                self.wfile.flush()
                while True:
                    time.sleep(15)
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except OSError:
                return

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd


# -- optional Windows popup --------------------------------------------------


def popup_available() -> bool:
    if os.name != "nt":
        return False
    if not (os.environ.get("SESSIONNAME") or os.environ.get("USERPROFILE")):
        return False
    try:
        import tkinter  # noqa: F401
    except Exception:
        return False
    return True


def ask_popup(job: dict) -> bool | None:
    """Yes/No dialog on a Windows desktop. None when no GUI is available (headless fallback)."""
    if not popup_available():
        return None
    try:
        import tkinter
        from tkinter import messagebox

        root = tkinter.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        answer = messagebox.askyesno("SafeBox 本地桥：是否批准？", approval_summary(job), parent=root)
        root.destroy()
        return bool(answer)
    except Exception:
        return None


def watch_popups(bridge: LocalBridge, interval: float = 2.0, stop: threading.Event | None = None) -> None:
    """Show a popup for each new pending job. Without a GUI the job simply stays pending for CLI approval."""
    seen: set[str] = set()
    stop = stop or threading.Event()
    while not stop.is_set():
        for job in bridge.store.all():
            if job["status"] == "pending_approval" and job["job_id"] not in seen:
                seen.add(job["job_id"])
                answer = ask_popup(job)
                if answer is None:
                    continue
                with contextlib.suppress(SafeBoxError):
                    if answer:
                        bridge.approve(job["job_id"], by="local-human:popup")
                    else:
                        bridge.deny(job["job_id"], by="local-human:popup")
        stop.wait(interval)


# -- CLI ---------------------------------------------------------------------


def add_bridge_parser(sub) -> None:
    bridge = sub.add_parser("bridge", help="本地 MCP 桥：翻译、排队、人工批准")
    actions = bridge.add_subparsers(dest="bridge_action", required=True)
    serve = actions.add_parser("serve", help="启动本地桥（默认 stdio）")
    serve.add_argument("--http", action="store_true", help="改用 HTTP，只监听 127.0.0.1，需要 Bearer 令牌")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--workspace", help="命令的工作目录，默认当前目录")
    serve.add_argument("--popup", action="store_true", help="Windows 桌面上为待批准任务弹确认框")
    serve.add_argument(
        "--auto-approve-readonly",
        action="store_true",
        help="自动批准并执行严格只读且低风险的命令（默认关闭；远程客户端无法打开）",
    )
    serve.add_argument("--rotate-token", action="store_true", help="重新生成 HTTP 令牌，旧令牌立即失效")
    serve.add_argument(
        "--permission-mode",
        choices=PERMISSION_MODES,
        default=None,
        help="strict（默认，全部人工批准）/ readonly-auto（严格只读低风险自动批准）/ yolo（策略允许的都自动执行）",
    )
    serve.add_argument("--yolo", action="store_true", help="等同于 --permission-mode yolo")
    actions.add_parser("watch", help="交互式批准控制台：编号批准/拒绝等待中的任务")
    gui = actions.add_parser("gui", help="打开原生桌面应用（customtkinter，不使用浏览器）")
    gui.add_argument("--web", action="store_true", help="改用本机网页界面（会打开浏览器应用窗口）")
    gui.add_argument("--tk", action="store_true", help="改用旧版 Tkinter 界面")
    gui.add_argument("--no-window", action="store_true", help="配合 --web：只启动界面服务，不自动打开窗口")
    for name in ("approve", "deny", "status"):
        actions.add_parser(name).add_argument("job_id")
    actions.add_parser("list").add_argument("--limit", type=int, default=20)
    actions.add_parser("pending", help="列出等待批准的任务")
    actions.add_parser("token", help="显示 HTTP 模式的本地令牌")
    tr = actions.add_parser("translate", help="只翻译，不执行")
    tr.add_argument("text", metavar="command")
    tr.add_argument("--target", choices=("windows", "linux"), default="windows")


def _interactive() -> bool:
    if sys.stdin is None:
        return False
    if os.name == "nt":
        # MSVCRT considers the NUL character device a TTY; it is not a human console.
        try:
            import ctypes
            import msvcrt

            mode = ctypes.c_uint()
            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
        except (OSError, ValueError):
            return False
    return sys.stdin.isatty()


# -- interactive approval console --------------------------------------------

WATCH_HELP = (
    "操作: y / 1 / y 1 = 批准（低风险直接执行；中高风险会再要求输入 6 位校验码）  "
    "n / n 1 / d 1 = 拒绝  数字 = 批准该编号（中高风险仍需校验码）  r 或回车 = 刷新  q = 退出"
)


def pending_jobs(bridge: LocalBridge) -> list[dict]:
    """Pending jobs, oldest first, so numbers stay stable while nothing changes."""
    # store.all() is newest first; reverse first so jobs created within the same millisecond keep arrival order.
    jobs = [j for j in reversed(bridge.store.all()) if j["status"] == "pending_approval"]
    return sorted(jobs, key=lambda j: j.get("created_at", 0))


def render_pending(jobs: list[dict], clean=str) -> str:
    lines = [f"SafeBox 本地桥 · 等待批准的任务: {len(jobs)}    {time.strftime('%H:%M:%S')}", ""]
    if not jobs:
        lines.append("  （没有等待批准的任务）")
    for index, job in enumerate(jobs, 1):
        command = clean(job["original_command"]).replace("\n", " ")
        if len(command) > 70:
            command = command[:67] + "..."
        lines.append(f"  [{index}] {job['risk_level']:<6} {job['job_id']}  {command}")
        if job["translated_command"] != job["original_command"]:
            translated = clean(job["translated_command"])
            lines.append(f"       -> {translated[:90]}{'...' if len(translated) > 90 else ''}")
    lines += ["", WATCH_HELP]
    return "\n".join(lines)


def _pick_index(jobs: list[dict], number: str | None) -> dict | None:
    if number is None:
        return jobs[0] if len(jobs) == 1 else None
    if number.isdigit() and 1 <= int(number) <= len(jobs):
        return jobs[int(number) - 1]
    return None


def handle_watch_command(bridge: LocalBridge, line: str, ask_code, say) -> bool:
    """Process one console line. Returns False when the user wants to quit.

    ask_code(job) -> str asks for the 6-char check code; say(text) prints.
    """
    parts = line.strip().split()
    if not parts:
        return True
    verb = parts[0].lower()
    if verb in ("q", "quit", "exit"):
        return False
    if verb in ("r", "refresh"):
        return True
    jobs = pending_jobs(bridge)
    number = None
    if verb.isdigit():
        # A bare number approves that job: low risk runs at once, medium/high still asks for the check code.
        if len(parts) != 1:
            say("看不懂这个输入。")
            return True
        parts = ["y", verb]
        verb = "y"
    if verb in ("y", "yes", "a", "approve", "n", "no", "d", "deny"):
        if len(parts) > 2 or (len(parts) == 2 and not parts[1].isdigit()):
            say("格式: y [编号] 或 n [编号]")
            return True
        number = parts[1] if len(parts) == 2 else None
    else:
        say("看不懂这个输入。")
        return True
    job = _pick_index(jobs, number)
    if job is None:
        say("没有这个编号，或者有多个任务时需要写编号，例如 y 2。" if jobs else "没有等待批准的任务。")
        return True
    try:
        if verb in ("n", "no", "d", "deny"):
            bridge.deny(job["job_id"], by="local-human:watch")
            say(f"已拒绝 {job['job_id']}，什么都没执行。")
            return True
        if job["risk_level"] != "low":
            short = job["job_id"][:6]
            say(approval_summary(job))
            if ask_code(job).strip() != short:
                say("校验码不对，没有批准，什么都没执行。")
                return True
        done = bridge.approve(job["job_id"], by="local-human:watch")
    except SafeBoxError as exc:
        say(str(exc))
        return True
    say(f"{done['job_id']} -> {done['status']}  exit={done['exit_code']}")
    if done["stdout"]:
        say(done["stdout"].rstrip())
    if done["stderr"]:
        say(done["stderr"].rstrip())
    return True


def _read_line_nonblocking(buffer: list[str], timeout: float) -> str | None:
    """Return a finished line, or None if none arrived within timeout. Keeps partial typing intact."""
    if os.name == "nt":
        import msvcrt

        deadline = time.monotonic() + timeout
        while True:
            while msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\r", "\n"):
                    print()
                    line = "".join(buffer)
                    buffer.clear()
                    return line
                if ch == "\x03":
                    raise KeyboardInterrupt
                if ch == "\x08":
                    if buffer:
                        buffer.pop()
                        print("\b \b", end="", flush=True)
                    continue
                if ch in ("\x00", "\xe0"):  # function/arrow keys: swallow the second code
                    if msvcrt.kbhit():
                        msvcrt.getwch()
                    continue
                buffer.append(ch)
                print(ch, end="", flush=True)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.05)
    import select

    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    if not ready:
        return None
    line = sys.stdin.readline()
    if line == "":
        raise EOFError
    return line.rstrip("\r\n")


def watch_console(bridge: LocalBridge, poll: float = 1.0) -> int:
    from .cli import clean, out

    interactive = _interactive()
    shown: list[str] | None = None
    buffer: list[str] = []

    def say(text: str) -> None:
        out(clean(text))

    def draw(jobs: list[dict]) -> None:
        nonlocal shown
        if interactive and not buffer:
            print("\033[2J\033[H", end="")
        out(render_pending(jobs, clean))
        shown = [j["job_id"] + j["status"] for j in jobs]
        if interactive:
            print("> ", end="", flush=True)

    try:
        while True:
            jobs = pending_jobs(bridge)
            signature = [j["job_id"] + j["status"] for j in jobs]
            # Never redraw while the person is in the middle of typing something.
            if shown is None or (signature != shown and not buffer):
                draw(jobs)
            if interactive:
                line = _read_line_nonblocking(buffer, poll)
                if line is None:
                    continue
            else:
                line = sys.stdin.readline()
                if line == "":
                    return 0
                line = line.rstrip("\r\n")
            refresh = not line.strip()

            def ask_code(job: dict) -> str:
                try:
                    return input(f"风险 {job['risk_level']}，请输入 {job['job_id'][:6]} 确认：")
                except EOFError:
                    return ""

            if not handle_watch_command(bridge, line, ask_code, say):
                return 0
            if refresh:
                shown = None
            else:
                shown = None  # after an action, show the updated list once
    except (KeyboardInterrupt, EOFError):
        print()
        return 0


def resolve_permission_mode(args) -> str | None:
    """Combine --permission-mode, --auto-approve-readonly and --yolo. None means 'use local config / strict'."""
    chosen = []
    if getattr(args, "permission_mode", None):
        chosen.append(args.permission_mode)
    if getattr(args, "auto_approve_readonly", False):
        chosen.append("readonly-auto")
    if getattr(args, "yolo", False):
        chosen.append("yolo")
    if len(set(chosen)) > 1:
        raise SafeBoxError("CONFLICTING_FLAGS", f"权限模式参数互相冲突: {', '.join(chosen)}；只选一种")
    return chosen[0] if chosen else None


def run_bridge_cli(args) -> int:
    from .cli import clean, out

    mode = resolve_permission_mode(args) if args.bridge_action == "serve" else None
    bridge = LocalBridge(args.home, getattr(args, "workspace", None), permission_mode=mode)
    action = args.bridge_action
    if action == "watch":
        return watch_console(bridge)
    if action == "gui":
        if getattr(args, "web", False):
            from .bridge_web_ui import main as web_main

            return web_main(open_window=not getattr(args, "no_window", False))
        if getattr(args, "tk", False):
            from .bridge_gui import legacy_main

            return legacy_main()
        from .bridge_gui import main as gui_main

        return gui_main()
    if action == "serve":
        if bridge.permission_mode == "yolo":
            print(YOLO_WARNING, file=sys.stderr, flush=True)
        elif bridge.auto_approve_readonly:
            print("bridge: 已开启只读自动批准（仅严格只读且低风险的命令）", file=sys.stderr)
        server = BridgeMcpServer(bridge)
        if args.popup:
            if popup_available():
                threading.Thread(target=watch_popups, args=(bridge,), daemon=True).start()
            else:
                print("bridge: 没有可用的图形界面，改用 safebox bridge approve 在终端批准", file=sys.stderr)
        if args.rotate_token:
            rotate_token(bridge.root)
            print(f"bridge: 已重新生成 HTTP 令牌 {bridge.root / 'http_token'}，旧令牌已失效", file=sys.stderr)
        if args.http:
            token = ensure_token(bridge.root)
            httpd = make_http_server(server, args.host, args.port, token)
            host, port = httpd.server_address[:2]
            print(f"bridge: http://{host}:{port}/mcp （仅本机，需 Authorization: Bearer <token>）", file=sys.stderr)
            print(f"bridge: 令牌文件 {bridge.root / 'http_token'}", file=sys.stderr)
            with contextlib.suppress(KeyboardInterrupt):
                httpd.serve_forever()
            return 0
        print("bridge: serving MCP on stdio", file=sys.stderr)
        server.serve()
        return 0
    if action == "token":
        out(ensure_token(bridge.root))
        return 0
    if action == "translate":
        out(json.dumps(bridge.precheck(args.text, "auto", args.target), ensure_ascii=False, indent=2))
        return 0
    if action in ("list", "pending"):
        jobs = bridge.store.all()
        if action == "pending":
            jobs = [j for j in jobs if j["status"] == "pending_approval"]
        for job in jobs[: getattr(args, "limit", 200)]:
            out(f"{job['job_id']}  {job['status']:<16}  {job['risk_level']:<7}  {clean(job['original_command'])}")
        return 0
    if action == "status":
        out(json.dumps(public_job(bridge.store.load(args.job_id)), ensure_ascii=False, indent=2))
        return 0
    job = bridge.store.load(args.job_id)
    if action == "deny":
        job = bridge.deny(args.job_id)
        out(f"已拒绝 {job['job_id']}，什么都没执行。")
        return 0
    # approve: same rule as 'safebox approve' -- a person at a terminal, no --yes.
    if not _interactive():
        message = "批准只能由人在终端里完成"
        if os.name == "nt":
            message += "；Windows Git Bash/mintty 不支持交互式批准，请改用 PowerShell 或 cmd"
        raise SafeBoxError("NEEDS_INTERACTIVE", message)
    if job["status"] != "pending_approval":
        raise SafeBoxError("BAD_STATE", f"任务 {job['job_id']} 现在是 {job['status']}")
    out(clean(approval_summary(job)))
    short = job["job_id"][:6]
    low = job["risk_level"] == "low"
    prompt = f"确认要在本机执行上面的命令，请输入 {'y 或 ' if low else ''}{short}："
    try:
        answer = input(prompt).strip()
    except EOFError:
        answer = ""
    if not (answer == short or (low and answer.lower() == "y")):
        out("没有批准，什么都没执行。")
        return 1
    job = bridge.approve(job["job_id"])
    out(f"{job['job_id']} -> {job['status']}  exit={job['exit_code']}")
    if job["stdout"]:
        out(clean(job["stdout"]))
    if job["stderr"]:
        out(clean(job["stderr"]))
    return 0 if job["status"] == "completed" else 1


def main(argv=None) -> int:
    """'safebox-bridge <action>' behaves exactly like 'safebox bridge <action>'."""
    from .cli import main as cli_main

    argv = list(sys.argv[1:] if argv is None else argv)
    prefix: list[str] = []
    if "--home" in argv:
        i = argv.index("--home")
        if i + 1 < len(argv):
            prefix = ["--home", argv[i + 1]]
            del argv[i : i + 2]
    return cli_main([*prefix, "bridge", *argv])


if __name__ == "__main__":
    sys.exit(main())
