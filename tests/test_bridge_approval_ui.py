"""Approval-UI layout helpers and the shim/tunnel startup fixes (no window needed, except the xvfb smoke test)."""

import os
import time

import pytest

from safebox import bridge_gui as g
from safebox import bridge_web_ui as w


def test_command_preview_is_one_short_line():
    assert g.command_preview("a\nb\n  c") == "a b c"
    long = "Get-ChildItem " * 50
    preview = g.command_preview(long)
    assert len(preview) <= g.PREVIEW_CHARS
    assert preview.endswith("…")
    assert "\n" not in g.command_preview("x\n" * 100)


def test_confirm_dialog_bounds_cap_height_at_80_percent():
    width, height = g.confirm_dialog_bounds(1920, 1080)
    assert width <= 560
    assert height <= int(1080 * 0.8)
    width, height = g.confirm_dialog_bounds(1366, 768)
    assert height <= int(768 * 0.8)
    width, height = g.confirm_dialog_bounds(320, 240)
    assert width >= 320 and height >= 220


def test_confirm_dialog_text_keeps_full_command():
    job = {"original_command": "line1\nline2", "translated_command": "t"}
    text = g.confirm_dialog_text(job)
    assert "line1\nline2" in text and "将执行" in text


def test_local_mcp_url():
    assert g.local_mcp_url(8765) == "http://127.0.0.1:8765/mcp"


def test_wait_for_shim_returns_when_listening():
    calls = {"n": 0}

    def listening(port):
        calls["n"] += 1
        assert port == g.SHIM_PORT
        return calls["n"] >= 3

    start = time.monotonic()
    assert g.wait_for_shim(timeout=5, interval=0.01, listening=listening) is True
    assert time.monotonic() - start < 2


def test_wait_for_shim_times_out():
    start = time.monotonic()
    assert g.wait_for_shim(timeout=0.2, interval=0.05, listening=lambda port: False) is False
    assert time.monotonic() - start >= 0.2


def test_start_workers_wait_for_shim_before_cloudflared():
    from pathlib import Path

    root = Path(g.__file__).parent
    for name in ("bridge_native_ui.py", "bridge_gui.py", "bridge_web_ui.py"):
        src = (root / name).read_text(encoding="utf-8")
        assert "wait_for_shim()" in src, name
        assert '"shim 未启动"' in src, name
        worker = src[src.index("def _start_worker(") :]
        worker = worker[: worker.index("\n    def ", 10)]
        assert worker.index("wait_for_shim()") < worker.index("build_cloudflared_argv("), name
        assert "TUNNEL_FAILED_LOG" in src, name
    assert g.TUNNEL_FAILED_LOG == "隧道失败，仅本机可用"


def test_pending_rows_pack_buttons_before_text():
    from pathlib import Path

    src = (Path(g.__file__).parent / "bridge_native_ui.py").read_text(encoding="utf-8")
    body = src[src.index("def _add_row(") : src.index("def _wrap_to_width(")]
    assert body.index('deny.pack(side="right"') < body.index("text.pack(")
    assert body.index('ok.pack(side="right"') < body.index("cmd.pack(")


def test_web_ui_confirm_dialog_scrolls_and_caps_height():
    html = w.PAGE if hasattr(w, "PAGE") else ""
    if not html:
        import inspect

        html = inspect.getsource(w)
    assert "max-height: 80vh" in html
    assert "dialog pre.cmd" in html
    assert 'id="codeInfo"' in html
    assert ".job button.sm { flex: none; }" in html


def _display_available() -> bool:
    if os.name == "nt":
        return True
    return bool(os.environ.get("DISPLAY"))


@pytest.mark.skipif(not _display_available(), reason="needs a display (use xvfb-run)")
@pytest.mark.parametrize("use_ctk", [True, False])
@pytest.mark.parametrize("size", ["520x760", "480x640"])
def test_approval_buttons_visible_with_long_command(use_ctk, size):
    tk = pytest.importorskip("tkinter")
    from safebox import bridge_native_ui as n

    if use_ctk and not n.HAS_CTK:
        pytest.skip("customtkinter not installed")
    try:
        root = n.ctk.CTk() if use_ctk else tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    long = "$src='E:\\桌面\\3宣2'; " + "Get-ChildItem -Recurse | ForEach-Object { $_.FullName }; " * 20
    try:
        app = n.NativeBridgeApp(root, use_ctk=use_ctk)
        root.geometry(size)
        root.update()
        app._show_pending(
            [
                {
                    "job_id": "73a467d7a860",
                    "risk_level": "medium",
                    "original_command": long,
                    "translated_command": long,
                    "status": "pending_approval",
                }
            ]
        )
        for _ in range(5):
            root.update()
            root.update_idletasks()
        frame = app.job_rows["73a467d7a860"]["frame"]
        assert frame.winfo_ismapped()
        found = {}

        def walk(widget):
            for child in widget.winfo_children():
                try:
                    label = child.cget("text")
                except Exception:
                    label = None
                if label in ("批准", "驳回") and child.winfo_class() in ("Button", "Frame"):
                    found.setdefault(label, child)
                walk(child)

        walk(frame)
        assert set(found) == {"批准", "驳回"}
        for label, button in found.items():
            x = button.winfo_rootx() - frame.winfo_rootx()
            assert button.winfo_ismapped(), label
            assert button.winfo_width() >= 40, (label, button.winfo_width())
            assert x >= 0 and x + button.winfo_width() <= frame.winfo_width() + 1, label
    finally:
        root.destroy()


@pytest.mark.skipif(not _display_available(), reason="needs a display (use xvfb-run)")
def test_confirm_dialog_keeps_buttons_on_screen_for_long_command():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    long = "\n".join(f"Write-Host line {i} " + "x" * 80 for i in range(200))
    job = {"job_id": "abcdef123456", "risk_level": "high", "original_command": long, "translated_command": long}
    report = {}

    def descendants(widget):
        out = []
        for child in widget.winfo_children():
            out.append(child)
            out += descendants(child)
        return out

    def inspect():
        dialog = [c for c in root.winfo_children() if isinstance(c, tk.Toplevel)][-1]
        dialog.update_idletasks()
        screen_h = dialog.winfo_screenheight()
        report["height"] = dialog.winfo_height()
        report["limit"] = int(screen_h * 0.8)
        buttons = [c for c in descendants(dialog) if c.winfo_class() == "Button"]
        report["buttons"] = [
            (b.cget("text"), b.winfo_ismapped(), b.winfo_rooty() + b.winfo_height() <= screen_h) for b in buttons
        ]
        entry = [c for c in descendants(dialog) if isinstance(c, tk.Entry)][0]
        entry.focus_force()
        dialog.update()
        entry.event_generate("<Escape>")
        dialog.update()

    try:
        root.after(400, inspect)
        result = g.ask_check_code(root, job, tk=tk)
    finally:
        root.destroy()
    assert result is None  # Escape cancels
    assert report["height"] <= report["limit"]
    assert {t for t, _, _ in report["buttons"]} == {"批准", "取消"}
    assert all(mapped and onscreen for _, mapped, onscreen in report["buttons"])
