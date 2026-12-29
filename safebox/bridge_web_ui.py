"""Modern local web UI for the SafeBox Local MCP Bridge (standard library only).

A tiny HTTP server bound to 127.0.0.1 on a free port serves one HTML page with three switchable
light themes. Every /api call needs the per-launch ui_token, a loopback Host header and, when the
browser sends one, a loopback Origin. The page opens in an Edge/Chrome --app window so it looks
like a standalone desktop app. Process handling reuses the helpers in bridge_gui.py.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .bridge_gui import (
    SHIM_PORT,
    TUNNEL_FAILED_LOG,
    build_cloudflared_argv,
    build_serve_argv,
    build_shim_argv,
    check_code_ok,
    default_workspace,
    extract_tunnel_url,
    find_cloudflared,
    find_shim,
    hidden_process_kwargs,
    local_mcp_url,
    needs_check_code,
    port_listening,
    read_token,
    read_token_if_exists,
    redact,
    stop_processes,
    validate_port,
    wait_for_shim,
)
from .errors import SafeBoxError
from .mcp_bridge import PERMISSION_MODES, LocalBridge

LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY = 64 * 1024
THEMES = ("porcelain", "paper", "sky")
DEFAULT_THEME = "sky"
APP_WINDOW_SIZE = "520,760"


# -- browser app window ------------------------------------------------------


def find_app_browser(which=shutil.which, exists=None) -> str | None:
    """Edge first, then Chrome, from PATH or the usual Windows install folders."""
    exists = exists or (lambda p: Path(p).is_file())
    for name in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        if found := which(name):
            return found
    candidates = []
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            candidates += [
                str(Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                str(Path(base) / "Google" / "Chrome" / "Application" / "chrome.exe"),
            ]
    return next((c for c in candidates if exists(c)), None)


def build_app_argv(browser: str, url: str, user_data_dir: str | None = None) -> list[str]:
    argv = [browser, f"--app={url}", f"--window-size={APP_WINDOW_SIZE}", "--no-first-run"]
    if user_data_dir:
        argv.append(f"--user-data-dir={user_data_dir}")
    return argv


# -- controller --------------------------------------------------------------


class BridgeController:
    """Owns the bridge/cloudflared/shim child processes and the approval queue."""

    def __init__(self, home=None):
        self.home = home
        self.bridge = LocalBridge(home)
        self.lock = threading.RLock()
        self.children: dict[str, subprocess.Popen] = {}
        self.status = "stopped"  # stopped | starting | running
        self.port: int | None = None
        self.mode = "readonly-auto"
        self.url = ""
        self.token = ""
        self.logs: deque[str] = deque(maxlen=2000)
        self.log_seq = 0
        self.busy: set[str] = set()

    def log(self, source: str, line: str) -> None:
        text = redact(line.rstrip(), [self.token, read_token_if_exists(self.home)])
        with self.lock:
            self.log_seq += 1
            self.logs.append(f"[{source}] {text}")

    def logs_text(self) -> list[str]:
        with self.lock:
            secrets_ = [self.token, read_token_if_exists(self.home)]
            return [redact(line, secrets_) for line in self.logs]

    def _spawn(self, name: str, argv: list[str]) -> subprocess.Popen:
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            **hidden_process_kwargs(),
        )
        with self.lock:
            self.children[name] = proc
        threading.Thread(target=self._pump, args=(name, proc), daemon=True).start()
        return proc

    def _pump(self, name: str, proc: subprocess.Popen) -> None:
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace")
            self.log(name, line)
            if name == "cloudflared" and (url := extract_tunnel_url(line)):
                self.url = url
        code = proc.wait()
        self.log(name, f"进程已退出，退出码 {code}")
        if (
            name == "cloudflared"
            and self.children.get("cloudflared") is proc
            and not self.url
            and self.status != "stopped"
        ):
            self.log("gui", TUNNEL_FAILED_LOG)
            with self.lock:
                if self.status != "stopped" and not self.url and self.port:
                    self.url = local_mcp_url(self.port)
        if name == "serve" and self.children.get("serve") is proc and self.status != "stopped":
            self.stop()

    def start(self, mode: str, port, workspace: str | None, rotate: bool) -> dict:
        if mode not in PERMISSION_MODES:
            raise SafeBoxError("INVALID_ARGS", "权限模式无效")
        port = validate_port(port)
        with self.lock:
            if self.status != "stopped":
                raise SafeBoxError("BAD_STATE", "桥已经在运行或正在启动")
            ws = Path(workspace).expanduser() if workspace else default_workspace(self.home)
            try:
                ws.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise SafeBoxError("PATH_INVALID", f"工作目录无法创建: {exc}") from exc
            if port_listening(port):
                raise SafeBoxError("PORT_BUSY", f"端口 {port} 已被占用，可能桥已经在运行")
            self.status, self.port, self.mode, self.url = "starting", port, mode, ""
        self.log("gui", f"启动中：模式 {mode}，端口 {port}，目录 {ws}")
        threading.Thread(target=self._start_worker, args=(port, ws, mode, bool(rotate)), daemon=True).start()
        return self.state()

    def _start_worker(self, port: int, ws: Path, mode: str, rotate: bool) -> None:
        try:
            serve = self._spawn("serve", build_serve_argv(port, ws, mode, rotate))
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not port_listening(port):
                if serve.poll() is not None:
                    raise SafeBoxError("START_FAILED", "桥进程启动失败，请展开日志查看原因")
                time.sleep(0.2)
            if not port_listening(port):
                raise SafeBoxError("START_FAILED", "桥进程 20 秒内没有开始监听")
            self.token = read_token(self.home)
            shim = find_shim()
            if shim is not None and not port_listening(SHIM_PORT):
                self._spawn("shim", build_shim_argv(shim))
                self.log("gui", f"已启动 quick_service_shim: {shim}")
            if shim is not None and not wait_for_shim():
                # cloudflared is still started: it reports its own error if the shim never came up.
                self.log("gui", "shim 未启动")
            cloudflared = find_cloudflared()
            if cloudflared:
                self._spawn("cloudflared", build_cloudflared_argv(cloudflared, port, shim is not None))
            else:
                self.log("gui", "没有找到 cloudflared，只在本机 127.0.0.1 提供服务")
                self.url = local_mcp_url(port)
            if self.status == "starting":
                self.status = "running"
                self.log("gui", "运行中")
        except Exception as exc:
            self.log("gui", f"启动失败: {exc}")
            self.stop()

    def stop(self) -> dict:
        with self.lock:
            procs = list(self.children.values())
            self.children.clear()
            self.status, self.url = "stopped", ""
        if procs:
            stop_processes(procs)
            self.log("gui", "已停止所有子进程")
        return self.state()

    def pending(self) -> list[dict]:
        jobs = [j for j in self.bridge.store.all() if j["status"] == "pending_approval"]
        jobs.sort(key=lambda j: (j.get("created_at", 0), j.get("seq", 0)))
        keys = ("job_id", "risk_level", "original_command", "translated_command", "target_os", "warnings")
        return [{k: j.get(k) for k in keys} for j in jobs]

    def approve(self, job_id, code=None) -> dict:
        job = self.bridge.store.load(job_id)
        if job["status"] != "pending_approval":
            raise SafeBoxError("BAD_STATE", f"任务现在是 {job['status']}")
        if needs_check_code(job["risk_level"]) and not check_code_ok(job_id, job["risk_level"], code):
            raise SafeBoxError("CHECK_CODE_MISMATCH", "校验码不对，没有批准，什么都没执行")
        done = self.bridge.approve(job_id, by="local-human")
        self.log("gui", f"{job_id} -> {done['status']} exit={done['exit_code']}")
        return {"job_id": job_id, "status": done["status"], "exit_code": done["exit_code"]}

    def deny(self, job_id) -> dict:
        job = self.bridge.deny(job_id, by="local-human")
        self.log("gui", f"{job_id} -> denied")
        return {"job_id": job_id, "status": job["status"]}

    def state(self) -> dict:
        return {
            "status": self.status,
            "port": self.port,
            "mode": self.mode,
            "url": self.url,
            "token": self.token if self.status == "running" else "",
            "pending": self.pending(),
            "logs": self.logs_text()[-400:],
            "defaults": {
                "workspace": str(default_workspace(self.home)),
                "port": 8765,
                "mode": "readonly-auto",
                "rotate": True,
            },
        }


# -- HTTP --------------------------------------------------------------------


def _host_ok(value: str | None, port: int) -> bool:
    if not value:
        return False
    host = value
    if host.startswith("["):
        host = host.split("]")[0] + "]"
    elif ":" in host:
        host, _, given_port = host.rpartition(":")
        if given_port != str(port):
            return False
    return host.strip("[]").lower() in LOOPBACK_NAMES


def _origin_ok(value: str | None, port: int) -> bool:
    if value is None:
        return True
    parts = urlsplit(value)
    return parts.scheme == "http" and (parts.hostname or "").lower() in LOOPBACK_NAMES and parts.port == port


def make_ui_server(controller: BridgeController, ui_token: str, on_shutdown=None) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "SafeBoxBridgeUI"

        def log_message(self, fmt, *args):  # never log request lines: they can carry the ui token
            pass

        @property
        def port(self) -> int:
            return self.server.server_address[1]

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'",
            )
            self.end_headers()
            with contextlib.suppress(OSError):
                self.wfile.write(body)

        def _json(self, code: int, data) -> None:
            self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _base_ok(self) -> bool:
            if not _host_ok(self.headers.get("Host"), self.port):
                self._json(403, {"ok": False, "error": "bad host"})
                return False
            if not _origin_ok(self.headers.get("Origin"), self.port):
                self._json(403, {"ok": False, "error": "bad origin"})
                return False
            return True

        def _token_ok(self, allow_query: bool = False) -> bool:
            given = self.headers.get("X-UI-Token", "")
            if not given and allow_query:
                given = (parse_qs(urlsplit(self.path).query).get("token") or [""])[0]
            if not hmac.compare_digest(given.encode(), ui_token.encode()):
                self._json(403, {"ok": False, "error": "missing or wrong ui token"})
                return False
            return True

        def _body(self) -> dict:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0:
                return {}
            if length > MAX_BODY:
                raise SafeBoxError("INVALID_ARGS", "请求太大")
            try:
                data = json.loads(self.rfile.read(length))
            except ValueError:
                raise SafeBoxError("INVALID_ARGS", "请求不是合法 JSON") from None
            return data if isinstance(data, dict) else {}

        def do_GET(self):
            parts = urlsplit(self.path)
            if not self._base_ok():
                return
            if parts.path in ("/", "/index.html"):
                given = (parse_qs(parts.query).get("token") or [""])[0]
                if not hmac.compare_digest(given.encode(), ui_token.encode()):
                    self._send(403, b"forbidden", "text/plain; charset=utf-8")
                    return
                self._send(200, HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            if parts.path == "/api/state":
                if self._token_ok():
                    self._json(200, {"ok": True, "data": controller.state()})
                return
            self._json(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            path = urlsplit(self.path).path
            if not self._base_ok():
                return
            if not path.startswith("/api/"):
                self._json(404, {"ok": False, "error": "not found"})
                return
            if not self._token_ok(allow_query=(path == "/api/shutdown")):
                return
            try:
                body = self._body()
                if path == "/api/start":
                    data = controller.start(
                        body.get("mode", "readonly-auto"),
                        body.get("port", 8765),
                        body.get("workspace"),
                        body.get("rotate", True) is True,
                    )
                elif path == "/api/stop":
                    data = controller.stop()
                elif path == "/api/approve":
                    data = controller.approve(body.get("job_id"), body.get("code"))
                elif path == "/api/deny":
                    data = controller.deny(body.get("job_id"))
                elif path == "/api/shutdown":
                    controller.stop()
                    self._json(200, {"ok": True})
                    if on_shutdown:
                        threading.Thread(target=on_shutdown, daemon=True).start()
                    return
                else:
                    self._json(404, {"ok": False, "error": "not found"})
                    return
                self._json(200, {"ok": True, "data": data})
            except SafeBoxError as exc:
                self._json(400, {"ok": False, "error_code": exc.code, "error": exc.message})
            except Exception as exc:  # keep the UI server alive
                self._json(500, {"ok": False, "error": str(exc)})

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    return httpd


def launch_window(url: str) -> subprocess.Popen | None:
    browser = find_app_browser()
    if not browser:
        webbrowser.open(url)
        return None
    profile = tempfile.mkdtemp(prefix="safebox-bridge-ui-")
    return subprocess.Popen(
        build_app_argv(browser, url, profile),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **hidden_process_kwargs(),
    )


def main(open_window: bool = True) -> int:
    controller = BridgeController()
    ui_token = secrets.token_urlsafe(32)
    stopped = threading.Event()
    httpd = make_ui_server(controller, ui_token, on_shutdown=stopped.set)
    port = httpd.server_address[1]
    url = f"http://127.0.0.1:{port}/?token={ui_token}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    window = launch_window(url) if open_window else None
    try:
        if window is not None:
            # Edge may hand the window to an existing process and exit; keep serving until shutdown.
            while not stopped.wait(1.0):
                pass
        else:
            while not stopped.wait(1.0):
                pass
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop()
        httpd.shutdown()
        httpd.server_close()
        if window is not None and window.poll() is None:
            with contextlib.suppress(OSError):
                window.terminate()
    return 0


# -- single-file UI ----------------------------------------------------------

HTML = r"""<!doctype html>
<html lang="zh-CN" data-theme="sky">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SafeBox 本地桥</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    font-family: "Segoe UI", "Microsoft YaHei", "PingFang SC", system-ui, sans-serif;
    background: var(--bg); color: var(--fg); font-size: 13px;
    transition: background .2s, color .2s;
  }
  :root, [data-theme="sky"] {
    --bg: linear-gradient(160deg, #f3f9ff 0%, #eaf4ff 100%);
    --fg: #162a45; --muted: #2b7bb9; --card: rgba(255,255,255,.94); --border: #cfe7ff;
    --field: #eef7ff; --field-border: #d5ecff; --accent: #1aa3ff; --accent-2: #0284c7;
    --accent-fg: #fff; --soft: #dcf0ff; --soft-fg: #0275b8; --seg: #dceeff; --seg-border: #c3e2ff;
    --seg-active: #1aa3ff; --seg-active-fg: #fff; --header: linear-gradient(90deg, #1aa3ff, #38bdf8);
    --header-fg: #fff; --shadow: 0 4px 14px rgba(26,163,255,.10);
  }
  [data-theme="porcelain"] {
    --bg: #f8f9fb; --fg: #1c222e; --muted: #6e7b90; --card: #ffffff; --border: #e6eaf2;
    --field: #f4f6fa; --field-border: #e6eaf2; --accent: #1f6feb; --accent-2: #1b63e8;
    --accent-fg: #fff; --soft: #e9eef8; --soft-fg: #1b63e8; --seg: #ebeff6; --seg-border: #e3e7ef;
    --seg-active: #ffffff; --seg-active-fg: #1b63e8; --header: #ffffff; --header-fg: #2b3342;
    --shadow: 0 1px 3px rgba(24,34,56,.06);
  }
  [data-theme="paper"] {
    --bg: #f6f1e9; --fg: #332b22; --muted: #8c7b68; --card: #fdfbf7; --border: #e6dccd;
    --field: #f3ece1; --field-border: #e7ddd0; --accent: #4a7c59; --accent-2: #3d6a4a;
    --accent-fg: #fff; --soft: #efe4d5; --soft-fg: #9c4d24; --seg: #ebe3d6; --seg-border: #e4dacb;
    --seg-active: #fbf8f3; --seg-active-fg: #a8552a; --header: #fbf8f3; --header-fg: #463b2f;
    --shadow: 0 1px 3px rgba(70,50,30,.07);
  }
  .app { max-width: 560px; margin: 0 auto; min-height: 100%; display: flex; flex-direction: column; }
  header {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 12px 16px; background: var(--header); color: var(--header-fg);
    border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 2;
  }
  header h1 { font-size: 15px; font-weight: 700; }
  .themes { display: flex; gap: 4px; }
  .themes button {
    border: 1px solid rgba(127,127,127,.25); background: rgba(255,255,255,.55); color: inherit;
    border-radius: 999px; padding: 3px 9px; font-size: 11.5px; cursor: pointer;
  }
  .themes button.active { outline: 2px solid var(--accent); font-weight: 700; }
  main { padding: 12px; display: flex; flex-direction: column; gap: 10px; flex: 1; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 12px; box-shadow: var(--shadow); }
  .title { font-size: 11.5px; font-weight: 700; color: var(--muted); letter-spacing: .4px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; }
  .seg { display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px; padding: 4px; border-radius: 10px; background: var(--seg); border: 1px solid var(--seg-border); }
  .seg button { border: 0; background: transparent; color: var(--muted); padding: 7px 4px; border-radius: 7px; font-weight: 600; cursor: pointer; font-size: 12.5px; }
  .seg button.active { background: var(--seg-active); color: var(--seg-active-fg); box-shadow: 0 1px 4px rgba(0,0,0,.08); }
  details.settings { margin-top: 8px; }
  details.settings summary { cursor: pointer; color: var(--muted); font-size: 12px; }
  .grid { display: grid; grid-template-columns: 64px 1fr; gap: 6px 8px; align-items: center; margin-top: 8px; }
  input[type=text] { width: 100%; padding: 6px 8px; border-radius: 8px; border: 1px solid var(--field-border); background: var(--field); color: var(--fg); font-size: 12.5px; }
  .check { display: flex; align-items: center; gap: 6px; margin-top: 8px; font-size: 12.5px; }
  .actions { display: flex; gap: 8px; align-items: center; margin-top: 10px; }
  button.btn { border: 0; border-radius: 9px; padding: 9px 12px; font-weight: 700; cursor: pointer; font-size: 13px; flex: 1; }
  button.btn:disabled { opacity: .5; cursor: default; }
  .primary { background: linear-gradient(90deg, var(--accent), var(--accent-2)); color: var(--accent-fg); }
  .ghost { background: var(--soft); color: var(--soft-fg); }
  .danger { background: #fde8e8; color: #b42318; }
  .pill { padding: 3px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 700; background: var(--soft); color: var(--soft-fg); white-space: nowrap; }
  .pill.running { background: #e6f7ee; color: #137a47; }
  .pill.starting { background: #fff4d6; color: #8a5a00; }
  .field { display: flex; align-items: center; gap: 6px; margin-top: 6px; }
  .field .val { flex: 1; min-width: 0; padding: 7px 10px; border-radius: 8px; background: var(--field); border: 1px solid var(--field-border); font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sm { border: 0; background: var(--soft); color: var(--soft-fg); border-radius: 6px; padding: 5px 9px; font-size: 11.5px; font-weight: 600; cursor: pointer; white-space: nowrap; }
  .label { width: 44px; color: var(--muted); font-size: 12px; flex: none; }
  .job { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 9px; background: var(--field); border: 1px solid var(--field-border); margin-top: 6px; min-width: 0; }
  .job .cmd { flex: 1 1 auto; min-width: 0; }
  .job .cmd div { white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; max-height: 4.8em; overflow: auto; }
  .job button.sm { flex: none; }
  .job .id { font-size: 11px; color: var(--muted); font-family: Consolas, monospace; }
  .risk { font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 999px; flex: none; }
  .risk.low { background: #e6f7ee; color: #137a47; }
  .risk.medium { background: #fff4d6; color: #8a5a00; }
  .risk.high { background: #fde8e8; color: #b42318; }
  .empty { color: var(--muted); font-size: 12px; padding: 6px 0; }
  pre { background: #0f172a; color: #dbeafe; border-radius: 8px; padding: 8px; font-size: 11.5px; max-height: 240px; overflow: auto; white-space: pre-wrap; word-break: break-all; margin-top: 8px; }
  .foot { display: flex; gap: 8px; }
  .msg { font-size: 12px; color: #b42318; min-height: 16px; }
  dialog { border: 1px solid var(--border); border-radius: 12px; padding: 16px; background: var(--card); color: var(--fg); width: 88%; max-width: 420px; max-height: 80vh; overflow: hidden; box-sizing: border-box; }
  dialog[open] { display: flex; flex-direction: column; }
  dialog::backdrop { background: rgba(0,0,0,.25); }
  dialog p { margin-bottom: 8px; word-break: break-all; flex: none; }
  dialog pre.cmd { flex: 1 1 auto; min-height: 0; max-height: 50vh; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; margin: 0 0 8px; }
  dialog input[type=text] { flex: none; }
  dialog .actions { flex: none; }
</style>
</head>
<body>
<div class="app">
  <header>
    <h1>SafeBox 本地桥</h1>
    <div class="themes" id="themes">
      <button data-theme="porcelain" title="方案 A · 白瓷极简">白瓷</button>
      <button data-theme="paper" title="方案 B · 奶油暖纸">暖纸</button>
      <button data-theme="sky" title="方案 C · 碧蓝清爽">碧蓝</button>
    </div>
  </header>
  <main>
    <section class="card">
      <div class="title"><span>权限模式</span><span class="pill" id="pill">已停止</span></div>
      <div class="seg" id="modes">
        <button data-mode="readonly-auto">只读自动</button>
        <button data-mode="yolo">全自动 YOLO</button>
        <button data-mode="strict">严格审批</button>
      </div>
      <label class="check"><input type="checkbox" id="rotate" checked> 启动时轮换令牌 (--rotate-token)</label>
      <details class="settings">
        <summary>工作目录与端口</summary>
        <div class="grid">
          <span>工作目录</span><input type="text" id="workspace">
          <span>端口</span><input type="text" id="port" value="8765">
        </div>
      </details>
      <div class="actions">
        <button class="btn primary" id="start">一键启动</button>
        <button class="btn ghost" id="stop">一键停止</button>
      </div>
      <div class="msg" id="msg"></div>
    </section>

    <section class="card">
      <div class="title"><span>连接信息</span></div>
      <div class="field"><span class="label">地址</span><span class="val" id="url">—</span><button class="sm" id="copyUrl">复制地址</button></div>
      <div class="field"><span class="label">令牌</span><span class="val" id="token">—</span><button class="sm" id="toggleToken">显示</button><button class="sm" id="copyToken">复制令牌</button></div>
    </section>

    <section class="card">
      <div class="title"><span>等待批准</span><span id="pendingCount"></span></div>
      <div id="jobs"><div class="empty">没有等待批准的任务</div></div>
    </section>

    <section class="card">
      <div class="title"><span>日志</span><button class="sm" id="toggleLog">展开日志</button></div>
      <pre id="log" hidden></pre>
    </section>

    <div class="foot"><button class="btn danger" id="quit">退出并停止</button></div>
  </main>
</div>

<dialog id="codeDialog">
  <p id="codeRisk"></p>
  <pre class="cmd" id="codeInfo"></pre>
  <p id="codePrompt"></p>
  <input type="text" id="codeInput" placeholder="输入 job_id 前 6 位" autocomplete="off">
  <div class="actions"><button class="btn ghost" id="codeCancel">取消</button><button class="btn primary" id="codeOk">批准</button></div>
</dialog>

<script>
(function () {
  const TOKEN = new URLSearchParams(location.search).get("token") || "";
  const $ = (id) => document.getElementById(id);
  const THEMES = ["porcelain", "paper", "sky"];
  let mode = "readonly-auto", showToken = false, state = null, defaultsApplied = false, quitting = false;

  function setTheme(t) {
    if (!THEMES.includes(t)) t = "sky";
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("safebox-bridge-theme", t); } catch (e) {}
    document.querySelectorAll("#themes button").forEach(b => b.classList.toggle("active", b.dataset.theme === t));
  }
  let saved = "sky";
  try { saved = localStorage.getItem("safebox-bridge-theme") || "sky"; } catch (e) {}
  setTheme(saved);
  document.querySelectorAll("#themes button").forEach(b => b.onclick = () => setTheme(b.dataset.theme));

  function setMode(m) {
    mode = m;
    document.querySelectorAll("#modes button").forEach(b => b.classList.toggle("active", b.dataset.mode === m));
  }
  document.querySelectorAll("#modes button").forEach(b => b.onclick = () => { if (!state || state.status === "stopped") setMode(b.dataset.mode); });
  setMode(mode);

  async function api(path, body) {
    const res = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "X-UI-Token": TOKEN, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({ ok: false, error: "响应无效" }));
    if (!data.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data.data;
  }
  function msg(text) { $("msg").textContent = text || ""; }

  async function copy(text, btn) {
    if (!text) return;
    try { await navigator.clipboard.writeText(text); } catch (e) {
      const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
      document.execCommand("copy"); ta.remove();
    }
    const old = btn.textContent; btn.textContent = "已复制"; setTimeout(() => btn.textContent = old, 1200);
  }

  function render(s) {
    state = s;
    if (!defaultsApplied) {
      $("workspace").value = s.defaults.workspace; $("port").value = s.defaults.port;
      $("rotate").checked = s.defaults.rotate; setMode(s.defaults.mode); defaultsApplied = true;
    }
    const pill = $("pill");
    pill.className = "pill" + (s.status === "running" ? " running" : s.status === "starting" ? " starting" : "");
    pill.textContent = s.status === "running" ? ("运行中 · " + s.port) : s.status === "starting" ? "启动中" : "已停止";
    $("start").disabled = s.status !== "stopped";
    $("stop").disabled = s.status === "stopped";
    $("url").textContent = s.url || "—";
    $("url").title = s.url || "";
    $("token").textContent = s.token ? (showToken ? s.token : "••••••••••••••••") : "—";
    renderJobs(s.pending || []);
    if (!$("log").hidden) {
      const pre = $("log"), atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 8;
      pre.textContent = (s.logs || []).join("\n");
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
  }

  function renderJobs(jobs) {
    $("pendingCount").textContent = jobs.length ? jobs.length + " 个" : "";
    const box = $("jobs");
    box.innerHTML = "";
    if (!jobs.length) { const d = document.createElement("div"); d.className = "empty"; d.textContent = "没有等待批准的任务"; box.appendChild(d); return; }
    jobs.forEach(j => {
      const row = document.createElement("div"); row.className = "job";
      const risk = document.createElement("span"); risk.className = "risk " + j.risk_level; risk.textContent = j.risk_level;
      const cmd = document.createElement("div"); cmd.className = "cmd";
      const c = document.createElement("div"); c.textContent = j.original_command; c.title = j.original_command + "\n→ " + j.translated_command;
      const id = document.createElement("div"); id.className = "id"; id.textContent = j.job_id + (j.translated_command !== j.original_command ? "  → " + j.translated_command : "");
      cmd.appendChild(c); cmd.appendChild(id);
      const ok = document.createElement("button"); ok.className = "sm"; ok.textContent = "批准"; ok.onclick = () => approve(j);
      const no = document.createElement("button"); no.className = "sm"; no.textContent = "驳回"; no.onclick = () => deny(j);
      row.appendChild(risk); row.appendChild(cmd); row.appendChild(ok); row.appendChild(no);
      box.appendChild(row);
    });
  }

  async function approve(j) {
    let code = null;
    if (j.risk_level !== "low") {
      code = await askCode(j);
      if (code === null) return;
    }
    try { await api("/api/approve", { job_id: j.job_id, code }); msg(""); } catch (e) { msg(e.message); }
    poll();
  }
  async function deny(j) {
    try { await api("/api/deny", { job_id: j.job_id }); msg(""); } catch (e) { msg(e.message); }
    poll();
  }
  function askCode(j) {
    return new Promise(resolve => {
      const dlg = $("codeDialog");
      $("codeRisk").textContent = "风险 " + j.risk_level;
      $("codeInfo").textContent = "命令:\n" + j.original_command + "\n\n将执行:\n" + j.translated_command;
      $("codeInfo").scrollTop = 0;
      $("codePrompt").textContent = "请输入校验码 " + j.job_id.slice(0, 6);
      $("codeInput").value = "";
      const done = (v) => { dlg.close(); resolve(v); };
      $("codeOk").onclick = () => done($("codeInput").value);
      $("codeCancel").onclick = () => done(null);
      dlg.oncancel = () => resolve(null);
      dlg.showModal(); $("codeInput").focus();
    });
  }

  $("start").onclick = async () => {
    msg("");
    try {
      await api("/api/start", { mode, port: $("port").value, workspace: $("workspace").value, rotate: $("rotate").checked });
    } catch (e) { msg(e.message); }
    poll();
  };
  $("stop").onclick = async () => { try { await api("/api/stop", {}); } catch (e) { msg(e.message); } poll(); };
  $("copyUrl").onclick = (e) => copy(state && state.url, e.target);
  $("copyToken").onclick = (e) => copy(state && state.token, e.target);
  $("toggleToken").onclick = () => { showToken = !showToken; $("toggleToken").textContent = showToken ? "隐藏" : "显示"; if (state) render(state); };
  $("toggleLog").onclick = () => { const p = $("log"); p.hidden = !p.hidden; $("toggleLog").textContent = p.hidden ? "展开日志" : "收起日志"; if (state) render(state); };

  function shutdown() {
    if (quitting) return;
    quitting = true;
    try { navigator.sendBeacon("/api/shutdown?token=" + encodeURIComponent(TOKEN)); } catch (e) {}
  }
  $("quit").onclick = async () => {
    quitting = true;
    try { await api("/api/shutdown", {}); } catch (e) {}
    document.body.innerHTML = "<p style='padding:24px'>已退出并停止。可以关闭此窗口。</p>";
    window.close();
  };
  window.addEventListener("beforeunload", shutdown);

  async function poll() {
    if (quitting) return;
    try { render(await api("/api/state")); } catch (e) { msg("无法连接本地界面服务：" + e.message); }
  }
  poll();
  setInterval(poll, 1200);
})();
<\/script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
