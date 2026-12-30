"""Headless tests for the desktop GUI helpers (no window is opened)."""

import subprocess
import sys
from pathlib import Path

import pytest

from safebox import bridge_gui as g
from safebox.errors import SafeBoxError

ROOT = Path(__file__).resolve().parents[1]


def test_extract_tunnel_url():
    line = "2026-12-28 INF |  https://brave-cat-123.trycloudflare.com   |"
    assert g.extract_tunnel_url(line) == "https://brave-cat-123.trycloudflare.com"
    assert g.extract_tunnel_url("no url here") is None
    assert g.extract_tunnel_url("") is None
    assert g.extract_tunnel_url("https://UPPER.trycloudflare.com") is None


def test_mask_and_redact_token():
    token = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
    masked = g.mask_token(token)
    assert token not in masked and masked == "\u2022" * 16
    assert g.mask_token(token, show=True) == token
    assert g.mask_token("") == ""
    assert token not in g.redact(f"Authorization: Bearer {token}", [token])


def test_validate_port():
    assert g.validate_port(" 8765 ") == 8765
    for bad in ("abc", "0", "70000", ""):
        with pytest.raises(SafeBoxError):
            g.validate_port(bad)


def test_serve_argv_all_modes_and_rotate():
    for mode in ("strict", "readonly-auto", "yolo"):
        for rotate in (False, True):
            argv = g.build_serve_argv(8765, "E:/ws", mode, rotate, executable="python")
            assert argv[:6] == ["python", "-m", "safebox.mcp_bridge", "serve", "--http", "--port"]
            assert argv[6] == "8765" and argv[7] == "--workspace" and argv[8] == "E:/ws"
            assert argv[9:11] == ["--permission-mode", mode]
            assert ("--rotate-token" in argv) is rotate
    with pytest.raises(SafeBoxError):
        g.build_serve_argv(8765, "ws", "nope")


def test_serve_argv_is_accepted_by_cli():
    argv = g.build_serve_argv(8765, "ws", "readonly-auto", True)
    proc = subprocess.run([sys.executable, *argv[1:], "--help"], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=30)
    assert proc.returncode == 0 and "--permission-mode" in proc.stdout


def test_cloudflared_argv_with_and_without_shim():
    plain = g.build_cloudflared_argv("cloudflared", 8765, use_shim=False)
    assert plain == [
        "cloudflared",
        "tunnel",
        "--no-autoupdate",
        "--url",
        "http://127.0.0.1:8765",
        "--http-host-header",
        "127.0.0.1:8765",
    ]
    shim = g.build_cloudflared_argv("cloudflared", 9000, use_shim=True)
    assert shim == [
        "cloudflared",
        "tunnel",
        "--no-autoupdate",
        "--quick-service",
        "http://127.0.0.1:8790",
        "--url",
        "http://127.0.0.1:9000",
        "--http-host-header",
        "127.0.0.1:9000",
    ]


def test_find_cloudflared_and_shim(tmp_path):
    exe = tmp_path / "cloudflared.exe"
    exe.write_text("")
    assert g.find_cloudflared(which=lambda name: None, candidates=(str(tmp_path / "nope"), str(exe))) == str(exe)
    assert g.find_cloudflared(which=lambda name: "/usr/bin/cloudflared", candidates=()) == "/usr/bin/cloudflared"
    assert g.find_cloudflared(which=lambda name: None, candidates=(str(tmp_path / "nope"),)) is None
    shim = tmp_path / "quick_service_shim.py"
    assert g.find_shim(tmp_path, preferred=str(tmp_path / "missing.py")) in (None, ROOT / "quick_service_shim.py")
    shim.write_text("")
    assert g.find_shim(tmp_path, preferred=str(tmp_path / "missing.py")) == shim
    preferred = tmp_path / "pref.py"
    preferred.write_text("")
    assert g.find_shim(tmp_path, preferred=str(preferred)) == preferred


def test_default_workspace_falls_back(tmp_path):
    assert (
        g.default_workspace(tmp_path / "home", preferred=str(tmp_path / "missing"))
        == (tmp_path / "home" / "bridge" / "workspace").resolve()
    )


def test_check_code_rules():
    job = "abc123def456"
    assert g.needs_check_code("low") is False
    assert g.needs_check_code("medium") and g.needs_check_code("high")
    assert g.check_code_ok(job, "low", None)
    assert g.check_code_ok(job, "medium", "abc123")
    assert g.check_code_ok(job, "high", " abc123 ")
    assert not g.check_code_ok(job, "medium", "wrong!")
    assert not g.check_code_ok(job, "high", None)
    assert not g.check_code_ok(job, "medium", "")


def test_stop_processes_terminates_children():
    procs = [
        subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], **g.hidden_process_kwargs())
        for _ in range(2)
    ]
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    codes = g.stop_processes([*procs, done, None], timeout=5)
    assert all(p.poll() is not None for p in procs)
    assert len(codes) == 3
    assert g.stop_processes([]) == []


def test_hidden_process_flags():
    kwargs = g.hidden_process_kwargs()
    if sys.platform == "win32":
        assert kwargs["creationflags"] == 0x08000000
    else:
        assert kwargs["start_new_session"] is True


def test_port_listening():
    import socket

    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        assert g.port_listening(port) is True
    assert g.port_listening(port) is False


def test_cli_has_gui_action():
    proc = subprocess.run(
        [sys.executable, "-m", "safebox", "bridge", "--help"], capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=30
    )
    assert "gui" in proc.stdout


def test_launcher_and_shortcut_script_files():
    launcher = (ROOT / "SafeBox_Bridge_App.pyw").read_text(encoding="utf-8")
    assert "safebox.bridge_gui" in launcher and "bridge_web_ui" not in launcher
    raw = (ROOT / "create_desktop_app_shortcut.ps1").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    assert "SafeBox" in text and "pythonw.exe" in text and "SafeBox_Bridge_App.pyw" in text
    assert 'pip install -e ".[gui]"' in text


# -- native customtkinter GUI ---------------------------------------------------


def test_native_theme_palettes():
    from safebox.bridge_native_ui import DEFAULT_THEME, THEMES

    expected = {
        "porcelain": {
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
    assert set(THEMES) == set(expected)
    for name, palette in expected.items():
        for key, value in palette.items():
            assert THEMES[name][key] == value, (name, key)
    assert [THEMES[t]["label"] for t in ("porcelain", "paper", "sky")] == ["白瓷", "暖纸", "碧蓝"]
    assert DEFAULT_THEME == "sky"


def test_native_ui_prefs_save_and_load(tmp_path):
    from safebox.bridge_native_ui import load_theme, prefs_path, save_theme

    assert prefs_path(tmp_path) == tmp_path / "bridge" / "ui_prefs.json"
    assert load_theme(tmp_path) == "sky"
    for theme in ("porcelain", "paper", "sky"):
        save_theme(theme, tmp_path)
        assert load_theme(tmp_path) == theme
    prefs_path(tmp_path).write_text('{"theme": "neon"}', encoding="utf-8")
    assert load_theme(tmp_path) == "sky"
    prefs_path(tmp_path).write_text("not json", encoding="utf-8")
    assert load_theme(tmp_path) == "sky"
    with pytest.raises(SafeBoxError):
        save_theme("neon", tmp_path)


def test_native_redact_token_alias():
    from safebox.bridge_native_ui import redact_token

    assert "secret-token-value" not in redact_token("token=secret-token-value", ["secret-token-value"])


def test_gui_extra_and_installers_install_customtkinter():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'gui = ["customtkinter>=5.2.2"]' in pyproject
    assert 'pip install -e ".[gui]"' in (ROOT / "install_local_bridge.bat").read_text(encoding="utf-8")
    ps1 = (ROOT / "create_desktop_app_shortcut.ps1").read_text(encoding="utf-8-sig")
    assert 'pip install -e ".[gui]"' in ps1


def test_cli_gui_defaults_to_native(monkeypatch, tmp_path):
    import safebox.bridge_gui as bridge_gui
    import safebox.bridge_web_ui as web_ui
    from safebox import mcp_bridge

    calls = []
    monkeypatch.setattr(bridge_gui, "main", lambda: calls.append("native") or 0)
    monkeypatch.setattr(bridge_gui, "legacy_main", lambda: calls.append("legacy") or 0)
    monkeypatch.setattr(web_ui, "main", lambda open_window=True: calls.append("web") or 0)
    home = str(tmp_path)
    mcp_bridge.main(["--home", home, "gui"])
    mcp_bridge.main(["--home", home, "gui", "--web"])
    mcp_bridge.main(["--home", home, "gui", "--tk"])
    assert calls == ["native", "web", "legacy"]


def _display_available():
    import os

    if os.name != "nt" and not os.environ.get("DISPLAY"):
        return False
    try:
        import tkinter as tk

        tk.Tk().destroy()
    except Exception:
        return False
    return True


NATIVE_SCRIPT = r"""
import json, sys, time, tkinter as tk
sys.path.insert(0, sys.argv[1])
home = sys.argv[2]
use_ctk = sys.argv[3] == "1"
from safebox import bridge_native_ui as native
from safebox.mcp_bridge import LocalBridge
b = LocalBridge(home)
for c in ["whoami", "echo hi > out.txt"]:
    b.submit({"command": c, "target_os": "windows"})
native.save_theme("paper", home)
root = native.ctk.CTk() if use_ctk else tk.Tk()
app = native.NativeBridgeApp(root, home, use_ctk=use_ctk)
root.update()
out = {"loaded": app.theme, "use_ctk": app.use_ctk, "steps": []}
for theme in ("porcelain", "paper", "sky"):
    app._theme_selected(native.THEMES[theme]["label"])
    root.update()
    bg = root.cget("fg_color") if use_ctk else root.cget("bg")
    out["steps"].append([theme, app.theme, bg, json.loads(native.prefs_path(home).read_text())["theme"]])
app.toggle_log(); root.update()
out["log_visible"] = app.log_visible
app.toggle_log(); root.update()
deadline = time.monotonic() + 10
while len(app.job_rows) < 2 and time.monotonic() < deadline:
    root.update(); time.sleep(0.1)
out["rows"] = sorted(app.job_rows)
out["status"] = app.status_var.get()
app.on_close()
print("RESULT" + json.dumps(out))
"""


def _run_native(tmp_path, use_ctk):
    import json

    script = tmp_path / "native_check.py"
    script.write_text(NATIVE_SCRIPT, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(script), str(ROOT), str(tmp_path / "home"), "1" if use_ctk else "0"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    line = [x for x in proc.stdout.splitlines() if x.startswith("RESULT")][-1]
    return json.loads(line[len("RESULT") :])


def _assert_native_result(result, use_ctk):
    from safebox.bridge_native_ui import THEMES

    assert result["use_ctk"] is use_ctk
    assert result["loaded"] == "paper"
    assert [s[0] for s in result["steps"]] == ["porcelain", "paper", "sky"]
    for theme, current, bg, saved in result["steps"]:
        assert current == theme and saved == theme
        assert THEMES[theme]["bg"] in (bg if isinstance(bg, list) else [bg])
    assert result["log_visible"] is True
    assert len(result["rows"]) == 2
    assert result["status"] == "已停止"


def test_native_gui_customtkinter_build_and_live_theme_switch(tmp_path):
    pytest.importorskip("customtkinter")
    if not _display_available():
        pytest.skip("no display")
    _assert_native_result(_run_native(tmp_path, True), True)


def test_native_gui_ttk_fallback_build_and_live_theme_switch(tmp_path):
    if not _display_available():
        pytest.skip("no display")
    _assert_native_result(_run_native(tmp_path, False), False)
