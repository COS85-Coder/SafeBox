"""Native modern desktop UI for the SafeBox Local MCP Bridge.

Built with customtkinter when it is installed (pip install -e ".[gui]"); otherwise it falls back to
classic ttk with the same layout and themes. No browser is involved. Process handling, translation
and approval rules reuse the helpers in bridge_gui.py.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

from .bridge_gui import (
    DEFAULT_PORT,
    SHIM_PORT,
    TUNNEL_FAILED_LOG,
    build_cloudflared_argv,
    build_serve_argv,
    build_shim_argv,
    check_code_ok,
    command_preview,
    default_workspace,
    enable_dpi_awareness,
    extract_tunnel_url,
    find_cloudflared,
    find_shim,
    hidden_process_kwargs,
    local_mcp_url,
    mask_token,
    needs_check_code,
    port_listening,
    read_token,
    read_token_if_exists,
    redact,
    stop_processes,
    validate_port,
    wait_for_shim,
)
from .bridge_gui import ask_check_code as ask_check_code_dialog
from .errors import SafeBoxError
from .mcp_bridge import LocalBridge, bridge_dir

try:
    import customtkinter as ctk
except Exception:  # not installed, or Tk missing
    ctk = None

HAS_CTK = ctk is not None

THEMES: dict[str, dict[str, str]] = {
    "porcelain": {
        "label": "白瓷",
        "bg": "#f8f9fb",
        "card": "#ffffff",
        "border": "#e3e7ef",
        "field": "#f2f5fa",
        "primary": "#1f6feb",
        "primary_hover": "#1558c0",
        "text": "#1c222e",
        "muted": "#647084",
    },
    "paper": {
        "label": "暖纸",
        "bg": "#f6f1e9",
        "card": "#fdfbf7",
        "border": "#e4dacb",
        "field": "#f1eae0",
        "primary": "#4a7c59",
        "primary_hover": "#3a6447",
        "text": "#332b22",
        "muted": "#8c7b68",
    },
    "sky": {
        "label": "碧蓝",
        "bg": "#eef6ff",
        "card": "#ffffff",
        "border": "#bfe0ff",
        "field": "#eaf4ff",
        "primary": "#1aa3ff",
        "primary_hover": "#0284c7",
        "text": "#162a45",
        "muted": "#4f7ca3",
    },
}
DEFAULT_THEME = "sky"
THEME_KEYS = ("bg", "card", "border", "field", "primary", "primary_hover", "text", "muted")
MODE_LABELS = {"readonly-auto": "只读自动", "yolo": "全自动 YOLO", "strict": "严格审批"}
RISK_COLORS = {"low": "#137a47", "medium": "#8a5a00", "high": "#b42318"}
RISK_BG = {"low": "#e6f7ee", "medium": "#fff4d6", "high": "#fde8e8"}


def redact_token(text: str, secrets) -> str:
    return redact(text, secrets)


# -- preferences -------------------------------------------------------------


def prefs_path(home=None) -> Path:
    return bridge_dir(home) / "ui_prefs.json"


def load_theme(home=None) -> str:
    try:
        data = json.loads(prefs_path(home).read_text(encoding="utf-8-sig"))
        theme = data.get("theme") if isinstance(data, dict) else None
    except (OSError, ValueError):
        return DEFAULT_THEME
    return theme if theme in THEMES else DEFAULT_THEME


def save_theme(theme: str, home=None) -> None:
    if theme not in THEMES:
        raise SafeBoxError("INVALID_ARGS", f"未知主题: {theme}")
    path = prefs_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    with contextlib.suppress(OSError, ValueError):
        loaded = json.loads(path.read_text(encoding="utf-8-sig"))
        data = loaded if isinstance(loaded, dict) else {}
    data["theme"] = theme
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def ui_font_family(root=None) -> str:
    if os.name == "nt":
        return "Microsoft YaHei UI"
    try:
        import tkinter.font as tkfont

        families = set(tkfont.families(root))
    except Exception:
        families = set()
    for name in ("Noto Sans CJK SC", "Noto Sans SC", "WenQuanYi Micro Hei", "Source Han Sans SC"):
        if name in families:
            return name
    return "Sans"


# -- app ---------------------------------------------------------------------


class NativeBridgeApp:
    """One window. Works with customtkinter, or with ttk when customtkinter is missing."""

    def __init__(self, root, home=None, use_ctk: bool | None = None):
        import tkinter as tk
        from tkinter import ttk

        self.tk, self.ttk = tk, ttk
        self.use_ctk = HAS_CTK if use_ctk is None else (use_ctk and HAS_CTK)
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
        self.job_rows: dict[str, dict] = {}
        self.theme = load_theme(home)
        self.family = ui_font_family(root)
        self.closed = False
        self.ui_queue: queue.Queue = queue.Queue()

        if self.use_ctk:
            ctk.set_appearance_mode("light")
        root.title("SafeBox 本地桥")
        root.geometry("520x760")
        root.minsize(480, 640)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._build()
        self.apply_theme(self.theme, save=False)
        self.refresh_pending()
        self.drain_log()

    # widget factories -----------------------------------------------------

    def font(self, size=13, weight="normal"):
        if self.use_ctk:
            return ctk.CTkFont(family=self.family, size=size, weight=weight)
        return (self.family, size, weight)

    def frame(self, parent, kind="bg"):
        if self.use_ctk:
            if kind == "card":
                return ctk.CTkFrame(parent, corner_radius=12, border_width=1)
            return ctk.CTkFrame(parent, corner_radius=0, fg_color="transparent")
        f = self.tk.Frame(parent, bd=0, highlightthickness=1 if kind == "card" else 0)
        f._kind = kind
        return f

    def label(self, parent, text="", size=13, weight="normal", muted=False, **kw):
        if self.use_ctk:
            w = ctk.CTkLabel(parent, text=text, font=self.font(size, weight), **kw)
        else:
            w = self.tk.Label(parent, text=text, font=self.font(size, weight), **kw)
        w._role = "muted" if muted else "text"
        return w

    def button(self, parent, text, command, kind="soft", **kw):
        if self.use_ctk:
            w = ctk.CTkButton(parent, text=text, command=command, corner_radius=9, font=self.font(13, "bold"), **kw)
        else:
            # Callers pass pixel sizes (customtkinter units); tk.Button width is in text units.
            if "width" in kw:
                kw["width"] = max(1, round(kw["width"] / 13))
            if "height" in kw:
                kw["height"] = max(1, round(kw["height"] / 24))
            w = self.tk.Button(
                parent, text=text, command=command, font=self.font(12, "bold"), relief="flat", bd=0, **kw
            )
        w._role = kind
        return w

    def entry(self, parent, variable, **kw):
        if self.use_ctk:
            return ctk.CTkEntry(parent, textvariable=variable, corner_radius=8, font=self.font(12), **kw)
        if "width" in kw:  # pixels -> text units
            kw["width"] = max(1, round(kw["width"] / 8))
        return self.tk.Entry(parent, textvariable=variable, font=self.font(12), relief="flat", **kw)

    def segmented(self, parent, values, command):
        if self.use_ctk:
            return ctk.CTkSegmentedButton(parent, values=values, command=command, font=self.font(12, "bold"))
        return _TtkSegmented(self, parent, values, command)

    # layout ---------------------------------------------------------------

    def _build(self) -> None:
        tk = self.tk
        self.mode = tk.StringVar(value="readonly-auto")
        self.rotate = tk.BooleanVar(value=True)
        self.workspace = tk.StringVar(value=str(default_workspace(self.home)))
        self.port = tk.StringVar(value=str(DEFAULT_PORT))
        self.status_var = tk.StringVar(value="已停止")

        self.container = self.frame(self.root)
        self.container.pack(fill="both", expand=True)

        # header
        self.header = self.frame(self.container)
        self.header.pack(fill="x", padx=14, pady=(12, 6))
        self.title_label = self.label(self.header, "SafeBox 本地桥", 17, "bold")
        self.title_label.pack(side="left")
        self.theme_switch = self.segmented(self.header, [THEMES[t]["label"] for t in THEMES], self._theme_selected)
        self.theme_switch.pack(side="right")
        self.status_pill = self.label(self.header, "", 12, "bold")
        self.status_pill.configure(textvariable=self.status_var)
        self.status_pill.pack(side="right", padx=10)

        # settings card
        self.settings_card = self.frame(self.container, "card")
        self.settings_card.pack(fill="x", padx=14, pady=6)
        self.mode_title = self.label(self.settings_card, "权限模式", 12, "bold", muted=True)
        self.mode_title.pack(anchor="w", padx=12, pady=(10, 4))
        self.mode_switch = self.segmented(self.settings_card, list(MODE_LABELS.values()), self._mode_selected)
        self.mode_switch.pack(fill="x", padx=12)
        self.mode_switch.set(MODE_LABELS["readonly-auto"])

        if self.use_ctk:
            self.rotate_switch = ctk.CTkSwitch(
                self.settings_card, text="启动时轮换令牌 (--rotate-token)", variable=self.rotate, font=self.font(12)
            )
        else:
            self.rotate_switch = tk.Checkbutton(
                self.settings_card, text="启动时轮换令牌 (--rotate-token)", variable=self.rotate, font=self.font(12)
            )
        self.rotate_switch.pack(anchor="w", padx=12, pady=(8, 4))

        row = self.frame(self.settings_card, "card-inner")
        row.pack(fill="x", padx=12, pady=(2, 12))
        self.ws_label = self.label(row, "目录", 12, muted=True)
        self.ws_label.pack(side="left")
        self.ws_entry = self.entry(row, self.workspace)
        self.ws_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.browse_btn = self.button(row, "浏览", self.browse, width=56)
        self.browse_btn.pack(side="left")
        self.port_label = self.label(row, "端口", 12, muted=True)
        self.port_label.pack(side="left", padx=(8, 0))
        self.port_entry = self.entry(row, self.port, width=64)
        self.port_entry.pack(side="left", padx=6)

        # actions
        actions = self.frame(self.container)
        actions.pack(fill="x", padx=14, pady=6)
        # CTk sizes height in pixels; a classic tk.Button sizes it in text lines, so 42 would make
        # the buttons ~550 px tall and push the approval list (and its buttons) out of the window.
        tall = {"height": 42} if self.use_ctk else {}
        self.start_btn = self.button(actions, "一键启动", self.start, kind="primary", **tall)
        self.start_btn.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.stop_btn = self.button(actions, "一键停止", self.stop, kind="soft", **tall)
        self.stop_btn.pack(side="left", fill="x", expand=True, padx=(6, 0))
        self._set_enabled(self.stop_btn, False)
        self.msg_var = tk.StringVar(value="")
        self.msg_label = self.label(self.container, "", 12)
        self.msg_label.configure(textvariable=self.msg_var)
        self.msg_label._role = "error"
        self.msg_label.pack(anchor="w", padx=16)

        # connection card
        self.conn_card = self.frame(self.container, "card")
        self.conn_card.pack(fill="x", padx=14, pady=6)
        self.conn_title = self.label(self.conn_card, "连接信息", 12, "bold", muted=True)
        self.conn_title.pack(anchor="w", padx=12, pady=(10, 2))
        url_row = self.frame(self.conn_card, "card-inner")
        url_row.pack(fill="x", padx=12, pady=3)
        self.url_label = self.label(url_row, "地址", 12, muted=True)
        self.url_label.pack(side="left")
        self.url_var = tk.StringVar(value="—")
        self.url_entry = self.entry(url_row, self.url_var, state="readonly")
        self.url_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.copy_url_btn = self.button(url_row, "复制地址", lambda: self.copy(self.url, self.copy_url_btn, "复制地址"))
        self.copy_url_btn.pack(side="left")

        token_row = self.frame(self.conn_card, "card-inner")
        token_row.pack(fill="x", padx=12, pady=(3, 12))
        self.token_label = self.label(token_row, "令牌", 12, muted=True)
        self.token_label.pack(side="left")
        self.token_var = tk.StringVar(value="—")
        self.token_entry = self.entry(token_row, self.token_var, state="readonly")
        self.token_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.toggle_btn = self.button(token_row, "显示", self.toggle_token)
        self.toggle_btn.pack(side="left", padx=(0, 4))
        self.copy_token_btn = self.button(
            token_row, "复制令牌", lambda: self.copy(self.token, self.copy_token_btn, "复制令牌")
        )
        self.copy_token_btn.pack(side="left")

        # pending approvals card
        self.pending_card = self.frame(self.container, "card")
        self.pending_card.pack(fill="both", expand=True, padx=14, pady=6)
        head = self.frame(self.pending_card, "card-inner")
        head.pack(fill="x", padx=12, pady=(10, 2))
        self.pending_title = self.label(head, "等待批准", 12, "bold", muted=True)
        self.pending_title.pack(side="left")
        self.pending_count = self.label(head, "", 12, muted=True)
        self.pending_count.pack(side="right")
        if self.use_ctk:
            self.jobs_frame = ctk.CTkScrollableFrame(self.pending_card, fg_color="transparent")
        else:
            self.jobs_frame = tk.Frame(self.pending_card)
        self.jobs_frame.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.empty_label = self.label(self.jobs_frame, "没有等待批准的任务", 12, muted=True)
        self.empty_label.pack(anchor="w", padx=6, pady=6)

        # log drawer
        logbar = self.frame(self.container)
        logbar.pack(fill="x", padx=14, pady=(4, 10))
        self.log_btn = self.button(logbar, "展开日志", self.toggle_log)
        self.log_btn.pack(side="left")
        self.log_frame = self.frame(self.container, "card")
        if self.use_ctk:
            self.log_text = ctk.CTkTextbox(self.log_frame, height=150, font=self.font(11), wrap="word")
        else:
            self.log_text = tk.Text(self.log_frame, height=9, font=self.font(10), wrap="word", relief="flat")
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self.log_text.configure(state="disabled")

    # theme ----------------------------------------------------------------

    def _theme_selected(self, label: str) -> None:
        for key, theme in THEMES.items():
            if theme["label"] == label:
                self.apply_theme(key)

    def _mode_selected(self, label: str) -> None:
        if self.status != "已停止":
            self.mode_switch.set(MODE_LABELS[self.mode.get()])
            return
        for key, text in MODE_LABELS.items():
            if text == label:
                self.mode.set(key)

    def apply_theme(self, theme: str, save: bool = True) -> None:
        if theme not in THEMES:
            theme = DEFAULT_THEME
        self.theme = theme
        p = THEMES[theme]
        if save:
            with contextlib.suppress(OSError, SafeBoxError):
                save_theme(theme, self.home)
        self.theme_switch.set(p["label"])
        if self.use_ctk:
            self.root.configure(fg_color=p["bg"])
        else:
            self.root.configure(bg=p["bg"])
        self._walk(self.root, p)
        self._paint_status()
        for row in self.job_rows.values():
            self._paint_row(row, p)

    def _walk(self, widget, p) -> None:
        for child in widget.winfo_children():
            self._paint(child, p)
            self._walk(child, p)

    def _paint(self, w, p) -> None:
        kind = type(w).__name__
        role = getattr(w, "_role", None)
        try:
            if self.use_ctk:
                if kind == "CTkFrame":
                    if getattr(w, "_kind_card", False) or w.cget("border_width") == 1:
                        w.configure(fg_color=p["card"], border_color=p["border"])
                elif kind == "CTkScrollableFrame":
                    w.configure(fg_color="transparent")
                elif kind == "CTkLabel":
                    if role == "badge":
                        return
                    color = {"muted": p["muted"], "error": "#b42318", "pill": None}.get(role, p["text"])
                    if color:
                        w.configure(text_color=color)
                elif kind == "CTkButton":
                    if role == "primary":
                        w.configure(fg_color=p["primary"], hover_color=p["primary_hover"], text_color="#ffffff")
                    elif role == "danger":
                        w.configure(fg_color="#fde8e8", hover_color="#f9d2d2", text_color="#b42318")
                    else:
                        w.configure(fg_color=p["field"], hover_color=p["border"], text_color=p["primary"])
                elif kind == "CTkEntry":
                    w.configure(fg_color=p["field"], border_color=p["border"], text_color=p["text"])
                elif kind == "CTkSegmentedButton":
                    w.configure(
                        fg_color=p["field"],
                        selected_color=p["primary"],
                        selected_hover_color=p["primary_hover"],
                        unselected_color=p["field"],
                        unselected_hover_color=p["border"],
                        text_color=p["text"],
                    )
                elif kind == "CTkSwitch":
                    w.configure(progress_color=p["primary"], text_color=p["text"])
                elif kind == "CTkTextbox":
                    w.configure(fg_color=p["field"], text_color=p["text"], border_color=p["border"])
            else:
                if kind == "Frame":
                    card = getattr(w, "_kind", "") == "card" or getattr(w, "_row", False)
                    w.configure(bg=p["card"] if card else p["bg"], highlightbackground=p["border"])
                elif kind == "Label":
                    if role == "badge":
                        return
                    if role == "pill":
                        return
                    w.configure(
                        bg=self._parent_bg(w, p), fg={"muted": p["muted"], "error": "#b42318"}.get(role, p["text"])
                    )
                elif kind == "Button":
                    if role == "primary":
                        w.configure(bg=p["primary"], fg="#ffffff", activebackground=p["primary_hover"])
                    elif role == "danger":
                        w.configure(bg="#fde8e8", fg="#b42318", activebackground="#f9d2d2")
                    else:
                        w.configure(bg=p["field"], fg=p["primary"], activebackground=p["border"])
                elif kind == "Entry":
                    w.configure(bg=p["field"], fg=p["text"], readonlybackground=p["field"], insertbackground=p["text"])
                elif kind == "Checkbutton":
                    w.configure(bg=p["card"], fg=p["text"], activebackground=p["card"], selectcolor=p["field"])
                elif kind == "Text":
                    w.configure(bg=p["field"], fg=p["text"])
        except Exception:
            pass

    def _parent_bg(self, w, p) -> str:
        parent = w.master
        while parent is not None:
            if getattr(parent, "_kind", "") == "card" or getattr(parent, "_row", False):
                return p["card"]
            parent = getattr(parent, "master", None)
        return p["bg"]

    # helpers --------------------------------------------------------------

    def _set_enabled(self, button, enabled: bool) -> None:
        button.configure(state="normal" if enabled else "disabled")

    def msg(self, text: str) -> None:
        self.msg_var.set(text)

    def copy(self, text: str, button=None, label: str = "") -> None:
        if not text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        if button is not None:
            button.configure(text="已复制")
            self.root.after(1200, lambda: button.configure(text=label))

    def toggle_token(self) -> None:
        self.show_token = not self.show_token
        self.token_var.set(mask_token(self.token, self.show_token) if self.token else "—")
        self.toggle_btn.configure(text="隐藏" if self.show_token else "显示")

    def toggle_log(self) -> None:
        self.log_visible = not self.log_visible
        if self.log_visible:
            self.log_frame.pack(fill="x", padx=14, pady=(0, 10), before=self.log_btn.master)
        else:
            self.log_frame.pack_forget()
        self.log_btn.configure(text="收起日志" if self.log_visible else "展开日志")

    def browse(self) -> None:
        from tkinter import filedialog

        chosen = filedialog.askdirectory(initialdir=self.workspace.get() or None)
        if chosen:
            self.workspace.set(chosen)

    def set_status(self, text: str) -> None:
        self.status = text
        if text == "运行中" and self.port_running:
            self.status_var.set(f"运行中 · {self.port_running}")
        else:
            self.status_var.set(text)
        self._paint_status()
        running = text != "已停止"
        self._set_enabled(self.start_btn, not running)
        self._set_enabled(self.stop_btn, running)

    def _paint_status(self) -> None:
        colors = {
            "已停止": ("#eceff3", "#5b6472"),
            "启动中...": ("#fff4d6", "#8a5a00"),
            "运行中": ("#e6f7ee", "#137a47"),
        }
        bg, fg = colors.get(self.status, colors["已停止"])
        with contextlib.suppress(Exception):
            if self.use_ctk:
                self.status_pill.configure(fg_color=bg, text_color=fg, corner_radius=10, padx=10)
            else:
                self.status_pill.configure(bg=bg, fg=fg, padx=10, pady=2)
        self.status_pill._role = "pill"

    def log(self, source: str, line: str) -> None:
        self.log_queue.put(f"[{source}] {line.rstrip()}")

    def drain_log(self) -> None:
        if self.closed:
            return
        self._drain_ui()
        lines = []
        with contextlib.suppress(queue.Empty):
            while True:
                lines.append(self.log_queue.get_nowait())
        if lines:
            secrets_ = [self.token, read_token_if_exists(self.home)]
            self.log_text.configure(state="normal")
            for line in lines:
                self.log_text.insert("end", redact_token(line, secrets_) + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        self.root.after(300, self.drain_log)

    def _ui(self, fn, *args) -> None:
        """Queue a UI update from a worker thread; the main thread runs it in drain_log."""
        if not self.closed:
            self.ui_queue.put((fn, args))

    def _drain_ui(self) -> None:
        with contextlib.suppress(queue.Empty):
            while True:
                fn, args = self.ui_queue.get_nowait()
                with contextlib.suppress(Exception):
                    fn(*args)

    # start / stop ---------------------------------------------------------

    def start(self) -> None:
        if self.status != "已停止":
            return
        self.msg("")
        try:
            port = validate_port(self.port.get())
        except SafeBoxError as exc:
            self.msg(exc.message)
            return
        workspace = Path(self.workspace.get()).expanduser()
        try:
            workspace.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.msg(f"工作目录无法创建: {exc}")
            return
        if port_listening(port):
            self.msg(f"端口 {port} 已被占用，可能桥已经在运行。")
            return
        self.port_running = port
        self.set_status("启动中...")
        self.url, self.token = "", ""
        self.url_var.set("—")
        self.token_var.set("—")
        threading.Thread(
            target=self._start_worker, args=(port, workspace, self.mode.get(), self.rotate.get()), daemon=True
        ).start()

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
            if name == "cloudflared" and (found := extract_tunnel_url(line)):
                self.url = found
                self._ui(self.url_var.set, found)
        code = proc.wait()
        self.log(name, f"进程已退出，退出码 {code}")
        if (
            name == "cloudflared"
            and self.children.get("cloudflared") is proc
            and not self.url
            and self.status != "已停止"
        ):
            self.log("gui", TUNNEL_FAILED_LOG)
            self._ui(self._tunnel_failed)
        if name == "serve" and self.children.get("serve") is proc and self.status != "已停止":
            self._ui(self.stop)

    def _start_worker(self, port: int, workspace: Path, mode: str, rotate: bool) -> None:
        try:
            serve = self._spawn("serve", build_serve_argv(port, workspace, mode, rotate))
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not port_listening(port):
                if serve.poll() is not None:
                    raise SafeBoxError("START_FAILED", "桥进程启动失败，请展开日志查看原因")
                time.sleep(0.2)
            if not port_listening(port):
                raise SafeBoxError("START_FAILED", "桥进程 20 秒内没有开始监听")
            self.token = read_token(self.home)
            self._ui(self.token_var.set, mask_token(self.token, self.show_token))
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
                self._ui(self.url_var.set, self.url)
            if self.status == "启动中...":
                self._ui(self.set_status, "运行中")
        except Exception as exc:
            self.log("gui", f"启动失败: {exc}")
            self._ui(self._start_failed, str(exc))

    def _start_failed(self, message: str) -> None:
        self.stop()
        self.msg(message)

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
            threading.Thread(target=self._stop_worker, args=(procs,), daemon=True).start()
        self.set_status("已停止")
        self.url = ""
        self.url_var.set("—")

    def _stop_worker(self, procs) -> None:
        stop_processes(procs)
        self.log("gui", "已停止所有子进程")

    def on_close(self) -> None:
        self.closed = True
        procs = list(self.children.values())
        self.children.clear()
        stop_processes(procs)
        self.root.destroy()

    # approvals ------------------------------------------------------------

    def refresh_pending(self) -> None:
        if self.closed:
            return

        # Read on the Tk main thread: Tk calls scheduled from worker threads are not reliable.
        try:
            jobs = [j for j in self.bridge.store.all() if j["status"] == "pending_approval"]
        except Exception:
            jobs = []
        jobs.sort(key=lambda j: (j.get("created_at", 0), j.get("seq", 0)))
        self._show_pending(jobs)
        self.root.after(1500, self.refresh_pending)

    def _show_pending(self, jobs: list[dict]) -> None:
        signature = [(j["job_id"], j["status"]) for j in jobs]
        if signature == self.pending_signature:
            return
        self.pending_signature = signature
        for row in self.job_rows.values():
            row["frame"].destroy()
        self.job_rows.clear()
        self.pending_count.configure(text=f"{len(jobs)} 个" if jobs else "")
        if not jobs:
            self.empty_label.pack(anchor="w", padx=6, pady=6)
            return
        self.empty_label.pack_forget()
        p = THEMES[self.theme]
        for job in jobs:
            self._add_row(job, p)

    def _add_row(self, job: dict, p) -> None:
        tk = self.tk
        frame = self.frame(self.jobs_frame, "card")
        frame._row = True
        frame.pack(fill="x", padx=4, pady=3)
        risk = job["risk_level"]
        badge = tk.Label(
            frame,
            text=risk,
            font=self.font(11, "bold"),
            bg=RISK_BG.get(risk, "#eee"),
            fg=RISK_COLORS.get(risk, "#333"),
            padx=6,
        )
        badge._role = "badge"
        # Buttons are packed first: pack allocates space in packing order, so a long command label
        # packed first would take the whole row and squeeze the buttons to zero width in a
        # non-maximized window.
        deny = self.button(frame, "驳回", lambda j=job: self.deny_job(j), kind="danger", width=52)
        deny.pack(side="right", padx=(4, 8))
        ok = self.button(frame, "批准", lambda j=job: self.approve_job(j), kind="primary", width=52)
        ok.pack(side="right", padx=4)
        badge.pack(side="left", padx=(8, 6), pady=6)
        text = self.frame(frame, "card-inner")
        text.pack(side="left", fill="x", expand=True)
        cmd = self.label(text, command_preview(job["original_command"]), 12, anchor="w", justify="left")
        cmd.pack(anchor="w", fill="x")
        sub = job["job_id"]
        if job["translated_command"] != job["original_command"]:
            sub += "  → " + command_preview(job["translated_command"], 60)
        ident = self.label(text, sub, 10, muted=True, anchor="w", justify="left")
        ident.pack(anchor="w", fill="x")
        self._wrap_to_width(text, (cmd, ident))
        row = {"frame": frame, "text": text, "cmd": cmd, "ident": ident}
        self.job_rows[job["job_id"]] = row
        self._paint(frame, p)
        self._walk(frame, p)
        self._paint_row(row, p)

    def _wrap_to_width(self, container, labels) -> None:
        """Keep label wraplength in sync with the container width so text wraps instead of pushing."""

        def on_configure(event):
            width = max(int(event.width) - 6, 40)
            for label in labels:
                with contextlib.suppress(Exception):
                    label.configure(wraplength=width)

        container.bind("<Configure>", on_configure, add="+")

    def _paint_row(self, row, p) -> None:
        with contextlib.suppress(Exception):
            if self.use_ctk:
                row["frame"].configure(fg_color=p["field"], border_color=p["border"])
                row["text"].configure(fg_color="transparent")
            else:
                row["frame"].configure(bg=p["card"])
                row["text"].configure(bg=p["card"])
                row["cmd"].configure(bg=p["card"])
                row["ident"].configure(bg=p["card"])

    def approve_job(self, job: dict) -> None:
        from tkinter import messagebox

        if job["job_id"] in self.busy_jobs:
            return
        typed = None
        if needs_check_code(job["risk_level"]):
            typed = ask_check_code(self, job)
            if typed is None:
                return
        if not check_code_ok(job["job_id"], job["risk_level"], typed):
            messagebox.showwarning("SafeBox 本地桥", "校验码不对，没有批准，什么都没执行。")
            return
        self._run_decision(job["job_id"], True)

    def deny_job(self, job: dict) -> None:
        if job["job_id"] not in self.busy_jobs:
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


class _TtkSegmented:
    """Segmented control made of flat buttons, used when customtkinter is not installed."""

    def __init__(self, app: NativeBridgeApp, parent, values, command):
        self.app, self.values, self.command = app, list(values), command
        self.frame = app.tk.Frame(parent)
        self.frame._kind = "seg"
        self.buttons = {}
        self.value = self.values[0]
        for value in self.values:
            b = app.tk.Button(
                self.frame,
                text=value,
                relief="flat",
                bd=0,
                font=app.font(12, "bold"),
                command=lambda v=value: self._click(v),
            )
            b.pack(side="left", padx=2, pady=2)
            self.buttons[value] = b

    def pack(self, **kw):
        self.frame.pack(**kw)

    def _click(self, value):
        self.set(value)
        self.command(value)

    def set(self, value):
        self.value = value
        p = THEMES[self.app.theme]
        self.frame.configure(bg=p["field"])
        for v, b in self.buttons.items():
            if v == value:
                b.configure(bg=p["primary"], fg="#ffffff")
            else:
                b.configure(bg=p["field"], fg=p["text"])

    def winfo_children(self):
        return []


def ask_check_code(app: NativeBridgeApp, job: dict) -> str | None:
    """Modal dialog asking for job_id[:6]. Returns None if cancelled."""
    return ask_check_code_dialog(app.root, job, tk=app.tk, font=(app.family,), colors=THEMES[app.theme])


def main() -> int:
    import tkinter as tk

    enable_dpi_awareness()
    try:
        root = ctk.CTk() if HAS_CTK else tk.Tk()
    except tk.TclError as exc:
        print(f"无法打开图形界面: {exc}", file=sys.stderr)
        return 2
    NativeBridgeApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
