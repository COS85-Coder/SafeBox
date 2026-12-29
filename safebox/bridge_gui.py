"""Single-window desktop app for the SafeBox Local MCP Bridge (Tkinter, standard library only).

Starts the bridge HTTP server and a Cloudflare quick tunnel as hidden child processes (no console
windows on Windows), shows the tunnel URL and token, and lets the local user approve or deny
pending jobs. The plaintext token is only shown in the masked field and copied to the clipboard;
it is never written to the log.
"""

from __future__ import annotations

import contextlib
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .errors import SafeBoxError
from .mcp_bridge import PERMISSION_MODES, LocalBridge, bridge_dir, ensure_token

TUNNEL_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
SHIM_WAIT_SECONDS = 10.0
TUNNEL_FAILED_LOG = "隧道失败，仅本机可用"
PREVIEW_CHARS = 72
SHIM_PORT = 8790
DEFAULT_PORT = 8765
PREFERRED_WORKSPACE = "E:\\\u4f1a\u8bdd\\safebox_bridge_ws"
PREFERRED_SHIM = "E:\\\u4f1a\u8bdd\\safebox_bridge\\quick_service_shim.py"
CLOUDFLARED_CANDIDATES = (
    r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
    r"C:\Program Files\cloudflared\cloudflared.exe",
)
MASK = "\u2022" * 16
CREATE_NO_WINDOW = 0x08000000
MODE_LABELS = (("readonly-auto", "只读自动"), ("yolo", "全自动 YOLO"), ("strict", "严格审批"))


# -- pure helpers (tested headless) ------------------------------------------


def enable_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def extract_tunnel_url(text: str) -> str | None:
    match = TUNNEL_URL_RE.search(text or "")
    return match.group(0) if match else None


def mask_token(token: str, show: bool = False) -> str:
    if not token:
        return ""
    return token if show else MASK


def redact(text: str, secrets) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[token hidden]")
    return text


def default_workspace(home=None, preferred: str = PREFERRED_WORKSPACE) -> Path:
    if os.name == "nt" and Path(preferred).is_dir():
        return Path(preferred)
    return bridge_dir(home) / "workspace"


def find_cloudflared(which=shutil.which, candidates=CLOUDFLARED_CANDIDATES) -> str | None:
    found = which("cloudflared")
    if found:
        return found
    for candidate in candidates:
        if Path(candidate).is_file():
            return candidate
    return None


def find_shim(repo_root: Path | None = None, preferred: str = PREFERRED_SHIM) -> Path | None:
    options = [Path(preferred)]
    roots = [Path(repo_root)] if repo_root else []
    roots.append(Path(__file__).resolve().parents[1])
    for root in roots:
        options += [root / "quick_service_shim.py", root.parent / "quick_service_shim.py"]
    return next((p for p in options if p.is_file()), None)


def port_listening(port: int, host: str = "127.0.0.1", timeout: float = 0.3) -> bool:
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def local_mcp_url(port: int) -> str:
    """Address of the bridge on this machine, shown when no public tunnel is available."""
    return f"http://127.0.0.1:{int(port)}/mcp"


def wait_for_shim(timeout: float = SHIM_WAIT_SECONDS, interval: float = 0.2, listening=None, port: int | None = None) -> bool:
    """Wait until quick_service_shim listens on its port (at most *timeout* seconds)."""
    check = listening or port_listening
    shim_port = SHIM_PORT if port is None else port
    deadline = time.monotonic() + max(timeout, 0)
    while True:
        if check(shim_port):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def command_preview(text: str, limit: int = PREVIEW_CHARS) -> str:
    """One-line, length-capped preview of a command for the pending list (full text is in the dialog)."""
    flat = " ".join(str(text or "").split())
    if len(flat) <= limit:
        return flat
    return flat[: max(limit - 1, 0)] + "…"


def confirm_dialog_text(job: dict) -> str:
    """Full original and translated command, shown in the scrollable confirmation dialog."""
    return f"命令:\n{job.get('original_command', '')}\n\n将执行:\n{job.get('translated_command', '')}"


def confirm_dialog_bounds(screen_w: int, screen_h: int) -> tuple[int, int]:
    """(width, max height) of the confirmation dialog: never taller than 80% of the screen."""
    width = max(320, min(560, int(screen_w * 0.9)))
    height = max(220, int(screen_h * 0.8))
    return width, height


def windowless_python(executable: str = sys.executable) -> str:
    """pythonw.exe next to the current interpreter on Windows, so the shim opens no console."""
    if os.name == "nt":
        candidate = Path(executable).with_name("pythonw.exe")
        if candidate.is_file():
            return str(candidate)
    return executable


def validate_port(text) -> int:
    try:
        port = int(str(text).strip())
    except ValueError:
        raise SafeBoxError("INVALID_ARGS", "端口必须是数字") from None
    if not 1 <= port <= 65535:
        raise SafeBoxError("INVALID_ARGS", "端口必须在 1 到 65535 之间")
    return port


def build_serve_argv(
    port: int, workspace, mode: str, rotate_token: bool = False, executable: str = sys.executable
) -> list[str]:
    if mode not in PERMISSION_MODES:
        raise SafeBoxError("INVALID_ARGS", f"permission mode 只能是 {', '.join(PERMISSION_MODES)}")
    argv = [
        executable, "-m", "safebox.mcp_bridge", "serve", "--http",
        "--port", str(validate_port(port)), "--workspace", str(workspace), "--permission-mode", mode,
    ]  # fmt: skip
    if rotate_token:
        argv.append("--rotate-token")
    return argv


def build_cloudflared_argv(cloudflared: str, port: int, use_shim: bool, shim_port: int = SHIM_PORT) -> list[str]:
    p = validate_port(port)
    argv = [cloudflared, "tunnel", "--no-autoupdate"]
    if use_shim:
        argv += ["--quick-service", f"http://127.0.0.1:{shim_port}"]
    argv += ["--url", f"http://127.0.0.1:{p}", "--http-host-header", f"127.0.0.1:{p}"]
    return argv


def build_shim_argv(shim: Path, executable: str | None = None) -> list[str]:
    return [executable or windowless_python(), str(shim)]


def needs_check_code(risk_level: str) -> bool:
    return risk_level != "low"


def check_code_ok(job_id: str, risk_level: str, typed: str | None) -> bool:
    """Low risk needs no code; medium/high need the first 6 characters of the job id."""
    if not needs_check_code(risk_level):
        return True
    return isinstance(typed, str) and typed.strip() == job_id[:6]


def hidden_process_kwargs() -> dict:
    if os.name == "nt":
        return {"creationflags": CREATE_NO_WINDOW}
    return {"start_new_session": True}


def stop_processes(procs, timeout: float = 5.0) -> list[int]:
    """Terminate children (and their trees on Windows). Returns the exit codes."""
    procs = [p for p in procs if p is not None]
    for proc in procs:
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=CREATE_NO_WINDOW,
                        check=False,
                    )
                else:
                    proc.terminate()
    codes = []
    deadline = time.monotonic() + timeout
    for proc in procs:
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(max(0.1, deadline - time.monotonic()))
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(2)
        codes.append(proc.returncode)
    return codes


def read_token(home=None) -> str:
    path = bridge_dir(home) / "http_token"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return ensure_token(bridge_dir(home))


# -- GUI ---------------------------------------------------------------------


class BridgeApp:
    def __init__(self, root, home=None):
        import tkinter as tk
        from tkinter import ttk

        self.tk, self.ttk = tk, ttk
        self.root = root
        self.home = home
        self.bridge = LocalBridge(home)
        self.children: dict[str, subprocess.Popen] = {}
        self.log_queue: queue.Queue = queue.Queue()
        self.token = ""
        self.url = ""
        self.show_token = False
        self.status = "已停止"
        self.port_running: int | None = None
        self.log_visible = False
        self.pending_signature = None
        self.busy_jobs: set[str] = set()

        root.title("SafeBox 本地桥")
        root.minsize(760, 560)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._build()
        self.refresh_pending()
        self.drain_log()

    # layout ---------------------------------------------------------------

    def _build(self) -> None:
        tk, ttk = self.tk, self.ttk
        pad = {"padx": 8, "pady": 4}
        main = ttk.Frame(self.root, padding=10)
        main.pack(fill="both", expand=True)
        main.columnconfigure(1, weight=1)

        settings = ttk.LabelFrame(main, text="设置", padding=8)
        settings.grid(row=0, column=0, columnspan=3, sticky="ew", **pad)
        settings.columnconfigure(1, weight=1)

        ttk.Label(settings, text="权限模式").grid(row=0, column=0, sticky="w")
        self.mode = tk.StringVar(value="readonly-auto")
        modes = ttk.Frame(settings)
        modes.grid(row=0, column=1, columnspan=2, sticky="w")
        for value, label in MODE_LABELS:
            ttk.Radiobutton(modes, text=label, value=value, variable=self.mode).pack(side="left", padx=6)

        self.rotate = tk.BooleanVar(value=True)
        ttk.Checkbutton(settings, text="启动时轮换令牌 (--rotate-token)", variable=self.rotate).grid(
            row=1, column=1, sticky="w", pady=2
        )

        ttk.Label(settings, text="工作目录").grid(row=2, column=0, sticky="w")
        self.workspace = tk.StringVar(value=str(default_workspace(self.home)))
        ttk.Entry(settings, textvariable=self.workspace).grid(row=2, column=1, sticky="ew", padx=4)
        ttk.Button(settings, text="浏览...", command=self.browse).grid(row=2, column=2, sticky="e")

        ttk.Label(settings, text="端口").grid(row=3, column=0, sticky="w")
        self.port = tk.StringVar(value=str(DEFAULT_PORT))
        ttk.Entry(settings, textvariable=self.port, width=10).grid(row=3, column=1, sticky="w", padx=4)

        controls = ttk.Frame(main)
        controls.grid(row=1, column=0, columnspan=3, sticky="ew", **pad)
        self.start_btn = ttk.Button(controls, text="一键启动", command=self.start)
        self.start_btn.pack(side="left", padx=4)
        self.stop_btn = ttk.Button(controls, text="一键停止", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=4)
        self.status_var = tk.StringVar(value="已停止")
        self.status_label = tk.Label(controls, textvariable=self.status_var, bg="#dddddd", padx=12, pady=3)
        self.status_label.pack(side="left", padx=12)

        conn = ttk.LabelFrame(main, text="连接信息", padding=8)
        conn.grid(row=2, column=0, columnspan=3, sticky="ew", **pad)
        conn.columnconfigure(1, weight=1)
        ttk.Label(conn, text="隧道地址").grid(row=0, column=0, sticky="w")
        self.url_var = tk.StringVar(value="")
        ttk.Entry(conn, textvariable=self.url_var, state="readonly").grid(row=0, column=1, sticky="ew", padx=4)
        ttk.Button(conn, text="复制地址", command=lambda: self.copy(self.url_var.get())).grid(row=0, column=2)
        ttk.Label(conn, text="Bearer 令牌").grid(row=1, column=0, sticky="w", pady=4)
        self.token_var = tk.StringVar(value="")
        ttk.Entry(conn, textvariable=self.token_var, state="readonly").grid(row=1, column=1, sticky="ew", padx=4)
        token_btns = ttk.Frame(conn)
        token_btns.grid(row=1, column=2)
        ttk.Button(token_btns, text="复制令牌", command=lambda: self.copy(self.token)).pack(side="left")
        self.toggle_btn = ttk.Button(token_btns, text="显示", command=self.toggle_token)
        self.toggle_btn.pack(side="left", padx=4)

        pending = ttk.LabelFrame(main, text="等待批准", padding=8)
        pending.grid(row=3, column=0, columnspan=3, sticky="nsew", **pad)
        main.rowconfigure(3, weight=1)
        columns = ("risk", "job", "command")
        self.tree = ttk.Treeview(pending, columns=columns, show="headings", height=8, selectmode="browse")
        for col, title, width in (("risk", "风险", 70), ("job", "job_id", 120), ("command", "命令", 460)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        # Pack the buttons (and scrollbar) before the expanding tree: pack gives space in packing
        # order, so a wide tree would otherwise squeeze them out of a narrow window.
        btns = ttk.Frame(pending)
        btns.pack(side="right", fill="y", padx=8)
        scroll = ttk.Scrollbar(pending, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.configure(yscrollcommand=scroll.set)
        ttk.Button(btns, text="批准", command=self.approve_selected).pack(fill="x", pady=4)
        ttk.Button(btns, text="驳回", command=self.deny_selected).pack(fill="x", pady=4)

        logbar = ttk.Frame(main)
        logbar.grid(row=4, column=0, columnspan=3, sticky="ew", **pad)
        self.log_btn = ttk.Button(logbar, text="展开日志", command=self.toggle_log)
        self.log_btn.pack(side="left")
        self.log_frame = ttk.Frame(main)
        self.log_frame.grid(row=5, column=0, columnspan=3, sticky="nsew", **pad)
        self.log_text = tk.Text(self.log_frame, height=10, state="disabled", wrap="none")
        log_scroll = ttk.Scrollbar(self.log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="left", fill="y")
        self.log_frame.grid_remove()

    # helpers --------------------------------------------------------------

    def copy(self, text: str) -> None:
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)

    def toggle_token(self) -> None:
        self.show_token = not self.show_token
        self.token_var.set(mask_token(self.token, self.show_token))
        self.toggle_btn.configure(text="隐藏" if self.show_token else "显示")

    def toggle_log(self) -> None:
        self.log_visible = not self.log_visible
        if self.log_visible:
            self.log_frame.grid()
        else:
            self.log_frame.grid_remove()
        self.log_btn.configure(text="收起日志" if self.log_visible else "展开日志")

    def browse(self) -> None:
        from tkinter import filedialog

        chosen = filedialog.askdirectory(initialdir=self.workspace.get() or None)
        if chosen:
            self.workspace.set(chosen)

    def set_status(self, text: str) -> None:
        self.status = text
        self.status_var.set(text)
        colors = {"已停止": "#dddddd", "启动中...": "#ffe8a3", "运行中": "#b9e6b3"}
        self.status_label.configure(bg=colors.get(text, "#dddddd"))

    def log(self, source: str, line: str) -> None:
        self.log_queue.put(f"[{source}] {line.rstrip()}")

    def drain_log(self) -> None:
        lines = []
        with contextlib.suppress(queue.Empty):
            while True:
                lines.append(self.log_queue.get_nowait())
        if lines:
            secrets = [self.token, read_token_if_exists(self.home)]
            self.log_text.configure(state="normal")
            for line in lines:
                self.log_text.insert("end", redact(line, secrets) + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        self.root.after(300, self.drain_log)

    # start / stop ---------------------------------------------------------

    def start(self) -> None:
        from tkinter import messagebox

        if self.status != "已停止":
            return
        try:
            port = validate_port(self.port.get())
        except SafeBoxError as exc:
            messagebox.showerror("SafeBox 本地桥", exc.message)
            return
        workspace = Path(self.workspace.get()).expanduser()
        try:
            workspace.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("SafeBox 本地桥", f"工作目录无法创建: {exc}")
            return
        if port_listening(port):
            messagebox.showerror("SafeBox 本地桥", f"端口 {port} 已被占用，可能桥已经在运行。")
            return
        self.port_running = port
        self.url = ""
        self.set_status("启动中...")
        self.start_btn.configure(state="disabled")
        self.url_var.set("")
        mode, rotate = self.mode.get(), self.rotate.get()
        threading.Thread(target=self._start_worker, args=(port, workspace, mode, rotate), daemon=True).start()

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
        self.children[name] = proc
        threading.Thread(target=self._pump, args=(name, proc), daemon=True).start()
        return proc

    def _pump(self, name: str, proc: subprocess.Popen) -> None:
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace")
            self.log(name, line)
            if name == "cloudflared" and (url := extract_tunnel_url(line)):
                self.url = url
                self.root.after(0, self.url_var.set, url)
        code = proc.wait()
        self.log(name, f"进程已退出，退出码 {code}")
        if (
            name == "cloudflared"
            and self.children.get("cloudflared") is proc
            and not self.url
            and self.status != "已停止"
        ):
            self.log("gui", TUNNEL_FAILED_LOG)
            self.root.after(0, self._tunnel_failed)
        if name == "serve":
            self.root.after(0, self._serve_exited)

    def _start_worker(self, port: int, workspace: Path, mode: str, rotate: bool) -> None:
        try:
            serve = self._spawn("serve", build_serve_argv(port, workspace, mode, rotate))
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not port_listening(port):
                if serve.poll() is not None:
                    raise SafeBoxError("START_FAILED", "桥进程启动失败，请展开日志查看原因")
                time.sleep(0.2)
            self.token = read_token(self.home)
            self.root.after(0, self.token_var.set, mask_token(self.token, self.show_token))

            shim = find_shim()
            use_shim = shim is not None
            if shim is not None and not port_listening(SHIM_PORT):
                self._spawn("shim", build_shim_argv(shim))
                self.log("gui", f"已启动 quick_service_shim: {shim}")
            if shim is not None and not wait_for_shim():
                # cloudflared is still started: it reports its own error if the shim never came up.
                self.log("gui", "shim 未启动")
            cloudflared = find_cloudflared()
            if cloudflared:
                self._spawn("cloudflared", build_cloudflared_argv(cloudflared, port, use_shim))
            else:
                self.log("gui", "没有找到 cloudflared，只在本机 127.0.0.1 提供服务")
                self.url = local_mcp_url(port)
                self.root.after(0, self.url_var.set, self.url)
            self.root.after(0, self._started)
        except Exception as exc:
            self.log("gui", f"启动失败: {exc}")
            self.root.after(0, self._start_failed)

    def _started(self) -> None:
        self.set_status("运行中")
        self.stop_btn.configure(state="normal")

    def _start_failed(self) -> None:
        self.stop()
        from tkinter import messagebox

        messagebox.showerror("SafeBox 本地桥", "启动失败，请展开日志查看原因。")

    def _serve_exited(self) -> None:
        if self.status != "已停止":
            self.stop()

    def _tunnel_failed(self) -> None:
        if self.status == "已停止" or self.url:
            return
        port = self.port_running or DEFAULT_PORT
        self.url = local_mcp_url(port)
        self.url_var.set(self.url)

    def stop(self) -> None:
        procs = list(self.children.values())
        self.children.clear()
        if procs:
            threading.Thread(target=self._stop_worker, args=(procs,), daemon=False).start()
        self.set_status("已停止")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.url = ""
        self.url_var.set("")

    def _stop_worker(self, procs) -> None:
        stop_processes(procs)
        self.log("gui", "已停止所有子进程")

    def on_close(self) -> None:
        procs = list(self.children.values())
        self.children.clear()
        stop_processes(procs)
        self.root.destroy()

    # approvals ------------------------------------------------------------

    def refresh_pending(self) -> None:
        def load():
            try:
                jobs = [j for j in self.bridge.store.all() if j["status"] == "pending_approval"]
            except Exception:
                jobs = []
            jobs.sort(key=lambda j: (j.get("created_at", 0), j.get("seq", 0)))
            self.root.after(0, self._show_pending, jobs)

        threading.Thread(target=load, daemon=True).start()
        self.root.after(1500, self.refresh_pending)

    def _show_pending(self, jobs: list[dict]) -> None:
        signature = [(j["job_id"], j["status"]) for j in jobs]
        if signature == self.pending_signature:
            return
        self.pending_signature = signature
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for job in jobs:
            preview = command_preview(job["original_command"], 160)
            self.tree.insert("", "end", iid=job["job_id"], values=(job["risk_level"], job["job_id"], preview))
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])

    def _selected_job(self) -> dict | None:
        from tkinter import messagebox

        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("SafeBox 本地桥", "请先选中一个等待批准的任务。")
            return None
        try:
            return self.bridge.store.load(selection[0])
        except SafeBoxError:
            return None

    def approve_selected(self) -> None:
        from tkinter import messagebox

        job = self._selected_job()
        if job is None or job["job_id"] in self.busy_jobs:
            return
        typed = None
        if needs_check_code(job["risk_level"]):
            typed = ask_check_code(self.root, job, tk=self.tk)
            if typed is None:
                return
        if not check_code_ok(job["job_id"], job["risk_level"], typed):
            messagebox.showwarning("SafeBox 本地桥", "校验码不对，没有批准，什么都没执行。")
            return
        self._run_decision(job["job_id"], True)

    def deny_selected(self) -> None:
        job = self._selected_job()
        if job is not None and job["job_id"] not in self.busy_jobs:
            self._run_decision(job["job_id"], False)

    def _run_decision(self, job_id: str, approve: bool) -> None:
        self.busy_jobs.add(job_id)

        def work():
            try:
                if approve:
                    done = self.bridge.approve(job_id, by="local-human")
                    self.log("gui", f"{job_id} -> {done['status']} exit={done['exit_code']}")
                else:
                    self.bridge.deny(job_id, by="local-human")
                    self.log("gui", f"{job_id} -> denied")
            except SafeBoxError as exc:
                self.log("gui", f"{job_id}: {exc}")
            finally:
                self.busy_jobs.discard(job_id)
                self.pending_signature = None

        threading.Thread(target=work, daemon=True).start()


def ask_check_code(root, job: dict, tk=None, font=None, colors: dict | None = None) -> str | None:
    """Modal "确认批准" dialog asking for job_id[:6]. Returns None if cancelled.

    The full command goes into a scrollable read-only text box and the dialog is capped at 80% of
    the screen height, so the 取消/批准 buttons stay on screen even for very long scripts.
    Escape or closing the window cancels.
    """
    if tk is None:
        import tkinter as tk

    c = {
        "card": "#ffffff",
        "field": "#f2f5fa",
        "primary": "#1f6feb",
        "text": "#1c222e",
        "muted": "#647084",
        "border": "#c9d1de",
    }
    c.update(colors or {})
    risk_colors = {"low": "#137a47", "medium": "#8a5a00", "high": "#b42318"}
    base_font = font or ("TkDefaultFont",)

    def sized(size, weight="normal"):
        if isinstance(base_font, tuple):
            return (*base_font[:1], size, weight) if base_font != ("TkDefaultFont",) else ("TkDefaultFont", size, weight)
        return base_font

    dialog = tk.Toplevel(root)
    dialog.title("确认批准")
    dialog.configure(bg=c["card"])
    dialog.transient(root)
    result: dict = {"value": None}
    width, max_h = confirm_dialog_bounds(dialog.winfo_screenwidth(), dialog.winfo_screenheight())

    # Buttons first, pinned to the bottom, so they always get their space.
    buttons = tk.Frame(dialog, bg=c["card"])
    buttons.pack(side="bottom", fill="x", padx=16, pady=(4, 14))
    entry_row = tk.Frame(dialog, bg=c["card"])
    entry_row.pack(side="bottom", fill="x", padx=16, pady=(0, 2))
    tk.Label(entry_row, text=f"请输入校验码 {job['job_id'][:6]}：", bg=c["card"], fg=c["text"], anchor="w").pack(
        anchor="w"
    )
    value = tk.StringVar()
    entry = tk.Entry(entry_row, textvariable=value, font=sized(12))
    entry.pack(fill="x", pady=6)

    risk = job.get("risk_level", "")
    tk.Label(
        dialog,
        text=f"风险 {risk}",
        bg=c["card"],
        fg=risk_colors.get(risk, c["text"]),
        font=sized(12, "bold"),
    ).pack(side="top", anchor="w", padx=16, pady=(14, 4))

    box = tk.Frame(dialog, bg=c["card"])
    box.pack(side="top", fill="both", expand=True, padx=16, pady=(0, 8))
    text = tk.Text(
        box,
        wrap="char",
        height=8,
        width=40,
        font=sized(11),
        bg=c["field"],
        fg=c["text"],
        relief="flat",
        highlightthickness=1,
        highlightbackground=c["border"],
        padx=6,
        pady=4,
    )
    scroll = tk.Scrollbar(box, orient="vertical", command=text.yview)
    text.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    text.pack(side="left", fill="both", expand=True)
    text.insert("1.0", confirm_dialog_text(job))
    text.configure(state="disabled")

    def ok(_event=None):
        result["value"] = value.get()
        dialog.destroy()
        return "break"

    def cancel(_event=None):
        dialog.destroy()
        return "break"

    tk.Button(buttons, text="取消", command=cancel, relief="flat", bg=c["field"], fg=c["text"]).pack(
        side="right", padx=4
    )
    tk.Button(buttons, text="批准", command=ok, relief="flat", bg=c["primary"], fg="#ffffff").pack(side="right", padx=4)
    entry.bind("<Return>", ok)
    # Bind on the dialog and on its children: the key goes to the focused widget (the entry).
    for widget in (dialog, entry, text):
        widget.bind("<Escape>", cancel)
    dialog.protocol("WM_DELETE_WINDOW", cancel)

    def wheel(event):
        if getattr(event, "num", None) == 4 or getattr(event, "delta", 0) > 0:
            text.yview_scroll(-3, "units")
        else:
            text.yview_scroll(3, "units")
        return "break"

    for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        text.bind(seq, wheel)

    dialog.update_idletasks()
    height = min(max(dialog.winfo_reqheight(), 260), max_h)
    screen_w, screen_h = dialog.winfo_screenwidth(), dialog.winfo_screenheight()
    x = root.winfo_rootx() + (root.winfo_width() - width) // 2
    y = root.winfo_rooty() + (root.winfo_height() - height) // 3
    x = min(max(x, 0), max(screen_w - width, 0))
    y = min(max(y, 0), max(screen_h - height - 40, 0))
    dialog.geometry(f"{width}x{height}+{x}+{y}")
    dialog.minsize(min(width, 320), min(height, 240))
    dialog.maxsize(max(width, screen_w), max_h)
    entry.focus_set()
    dialog.grab_set()
    root.wait_window(dialog)
    return result["value"]


def read_token_if_exists(home=None) -> str:
    path = bridge_dir(home) / "http_token"
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def main() -> int:
    """Open the native desktop app (customtkinter, or ttk if customtkinter is missing). No browser."""
    from .bridge_native_ui import main as native_main

    return native_main()


def legacy_main() -> int:
    """Open the old plain Tkinter window (safebox bridge gui --tk)."""
    enable_dpi_awareness()
    try:
        import tkinter as tk
    except Exception:
        print("需要 Tkinter 才能打开图形界面", file=sys.stderr)
        return 2
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"无法打开图形界面: {exc}", file=sys.stderr)
        return 2
    BridgeApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
