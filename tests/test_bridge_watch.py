"""Read-only auto-approval, the watch console, low-risk approval, uname translation and token rotation."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import requires_bash

from safebox.bridge_translator import is_strictly_readonly, translate_command
from safebox.mcp_bridge import (
    LocalBridge,
    ensure_token,
    handle_watch_command,
    pending_jobs,
    render_pending,
    rotate_token,
    watch_console,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def bridge(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return LocalBridge(tmp_path / "home", ws)


def cli(home, *args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "safebox", "--home", str(home), "bridge", *args],
        input=stdin,
        stdin=None if stdin is not None else subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=60,
    )


def audit(bridge):
    path = bridge.root / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# -- strict read-only classifier ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls",
        "ls -la",
        "pwd",
        "cat notes.txt",
        "uname",
        "uname -a",
        "whoami",
        "hostname",
        "git status",
        "git log --oneline",
        "git diff",
        "python --version",
        "git --version",
        "Get-ChildItem",
        "Get-Content a.txt",
        "Get-Location",
        "Get-Date",
        "Test-Path a.txt",
        "Get-ChildItem | Select-Object Name",
        "ls | Format-Table",
        "Write-Output hi",
        "ls && whoami",
    ],
)
def test_strictly_readonly_allows(command):
    assert is_strictly_readonly(command) is True


@pytest.mark.parametrize(
    "command",
    [
        "ls > out.txt",
        "ls >> out.txt",
        "cat < in.txt",
        "echo $(rm x)",
        "echo `whoami`",
        "ls; rm x",
        "ls && python evil.py",
        "ls | sh",
        "cat a & rm b",
        "Get-ChildItem | Remove-Item",
        "Set-Content a b",
        "Remove-Item a",
        "Copy-Item a b",
        "Move-Item a b",
        "New-Item a",
        "Expand-Archive a.zip",
        "Invoke-WebRequest http://x",
        "hostname newname",
        "date 010100002026",
        "git branch new",
        "git diff --output=x.patch",
        "git push",
        "Write-Output hi -OutFile x",
        "rm x",
        "python script.py",
        "",
        'echo "$HOME"',
    ],
)
def test_strictly_readonly_rejects(command):
    assert is_strictly_readonly(command) is False


# -- auto-approve flag -------------------------------------------------------


@pytest.mark.usefixtures("pretend_bash")
def test_auto_approve_off_by_default(bridge):
    assert bridge.submit({"command": "ls", "target_os": "linux"})["status"] == "pending_approval"


@requires_bash
def test_auto_approve_flag_runs_only_strict_low_readonly(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    bridge = LocalBridge(tmp_path / "home", ws, auto_approve_readonly=True)
    done = bridge.submit({"command": "echo-not", "target_os": "linux"})
    assert done["status"] == "pending_approval"
    done = bridge.submit({"command": "ls", "target_os": "linux"})
    assert done["status"] == "completed"
    assert done["decided_by"] == "auto-readonly"
    for command in ("ls > listed.txt", "ls && touch x", "ls; rm -rf build", "echo $(whoami)"):
        assert bridge.submit({"command": command, "target_os": "linux"})["status"] == "pending_approval"
    assert not (ws / "listed.txt").exists() and not (ws / "x").exists()
    entries = [e for e in audit(bridge) if e["event"] == "approved"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["by"] == "auto-readonly" and entry["job_id"] == done["job_id"]
    assert entry["command"] == "ls" and entry["risk_level"] == "low" and entry["strictly_readonly"] is True
    assert "translated_command" in entry and "target_os" in entry


def test_auto_approve_never_runs_blocked(tmp_path):
    from safebox.errors import SafeBoxError

    bridge = LocalBridge(tmp_path / "home", tmp_path, auto_approve_readonly=True)
    with pytest.raises(SafeBoxError):
        bridge.submit({"command": "cat .env", "target_os": "linux"})


def test_serve_flag_is_local_only(tmp_path):
    help_text = cli(tmp_path / "h", "serve", "--help").stdout
    assert "--auto-approve-readonly" in help_text and "--rotate-token" in help_text
    from safebox.mcp_bridge import BRIDGE_TOOLS

    for tool in BRIDGE_TOOLS:
        props = tool["inputSchema"]["properties"]
        assert not any("approve" in p or "auto" in p for p in props)
    names = {t["name"] for t in BRIDGE_TOOLS}
    assert names == {"translate_command", "submit_command", "get_command_status", "list_jobs"}


@requires_bash
def test_stdio_serve_with_flag_auto_approves(tmp_path):
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "submit_command", "arguments": {"command": "whoami", "target_os": "linux"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "submit_command", "arguments": {"command": "whoami > w.txt", "target_os": "linux"}},
        },
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "safebox", "--home", str(tmp_path / "h"), "bridge", "serve", "--auto-approve-readonly"],
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=60,
    )
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    assert replies[0]["result"]["structuredContent"]["data"]["status"] == "completed"
    assert replies[1]["result"]["structuredContent"]["data"]["status"] == "pending_approval"


# -- watch console -----------------------------------------------------------


def run_watch(bridge, lines, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(lines))
    monkeypatch.setattr(sys.stdout, "write", lambda s: len(s))
    return watch_console(bridge, poll=0.01)


@requires_bash
def test_watch_low_risk_single_y(bridge, monkeypatch):
    job = bridge.submit({"command": "echo low-ok", "target_os": "linux"})
    assert run_watch(bridge, "y\nq\n", monkeypatch) == 0
    done = bridge.status({"job_id": job["job_id"]})
    assert done["status"] == "completed" and "low-ok" in done["stdout"]
    assert done["decided_by"] == "local-human:watch"


@requires_bash
def test_watch_numbered_approve_and_deny(bridge, monkeypatch):
    first = bridge.submit({"command": "echo one", "target_os": "linux"})
    second = bridge.submit({"command": "echo two > two.txt", "target_os": "linux"})
    order = [j["job_id"] for j in pending_jobs(bridge)]
    assert order == [first["job_id"], second["job_id"]]
    run_watch(bridge, "y 1\nd 1\nq\n", monkeypatch)
    assert bridge.status({"job_id": first["job_id"]})["status"] == "completed"
    assert bridge.status({"job_id": second["job_id"]})["status"] == "denied"
    assert not (bridge.workspace / "two.txt").exists()


@requires_bash
def test_watch_number_alone_approves_low(bridge, monkeypatch):
    a = bridge.submit({"command": "echo a", "target_os": "linux"})
    b = bridge.submit({"command": "echo b", "target_os": "linux"})
    run_watch(bridge, "2\nq\n", monkeypatch)
    assert bridge.status({"job_id": b["job_id"]})["status"] == "completed"
    run_watch(bridge, "y 1\nq\n", monkeypatch)
    assert bridge.status({"job_id": b["job_id"]})["status"] == "completed"
    assert bridge.status({"job_id": a["job_id"]})["status"] == "completed"


@requires_bash
def test_watch_medium_requires_check_code(bridge, monkeypatch):
    job = bridge.submit({"command": "echo m > m.txt", "target_os": "linux"})
    assert job["risk_level"] == "medium"
    run_watch(bridge, "y\nwrong\nq\n", monkeypatch)
    assert bridge.status({"job_id": job["job_id"]})["status"] == "pending_approval"
    answers = iter([job["job_id"][:6]])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    run_watch(bridge, "y 1\nq\n", monkeypatch)
    assert bridge.status({"job_id": job["job_id"]})["status"] == "completed"


@pytest.mark.usefixtures("pretend_bash")
def test_watch_render_lists_numbers(bridge):
    bridge.submit({"command": "echo a", "target_os": "linux"})
    text = render_pending(pending_jobs(bridge))
    assert "[1]" in text and "low" in text and "echo a" in text


@requires_bash
def test_watch_cli_piped(bridge, tmp_path):
    job = bridge.submit({"command": "echo piped", "target_os": "linux"})
    proc = cli(tmp_path / "home", "watch", stdin="y\nq\n")
    assert proc.returncode == 0, proc.stderr
    assert bridge.status({"job_id": job["job_id"]})["status"] == "completed"


def test_handle_watch_unknown_input(bridge):
    said = []
    assert handle_watch_command(bridge, "blah", lambda j: "", said.append) is True
    assert handle_watch_command(bridge, "q", lambda j: "", said.append) is False


# -- approve <job_id> compatibility ------------------------------------------


def approve_pty(home, job_id, answer):
    import pty

    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(ROOT)
        os.environ["SAFEBOX_HOME"] = str(home)
        os.execv(sys.executable, [sys.executable, "-m", "safebox", "--home", str(home), "bridge", "approve", job_id])
    output = b""
    import select
    import time

    sent = False
    deadline = time.time() + 30
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if not sent and "请输入".encode() in output:
                os.write(fd, (answer + "\n").encode())
                sent = True
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), output.decode(errors="replace")


needs_pty = pytest.mark.skipif(os.name == "nt", reason="pty is Unix-only")


@needs_pty
@requires_bash
def test_approve_low_accepts_y_or_code(bridge, tmp_path):
    a = bridge.submit({"command": "echo ya", "target_os": "linux"})
    code, _ = approve_pty(tmp_path / "home", a["job_id"], "y")
    assert code == 0 and bridge.status({"job_id": a["job_id"]})["status"] == "completed"
    b = bridge.submit({"command": "echo yb", "target_os": "linux"})
    code, _ = approve_pty(tmp_path / "home", b["job_id"], b["job_id"][:6])
    assert code == 0 and bridge.status({"job_id": b["job_id"]})["status"] == "completed"


@needs_pty
@requires_bash
def test_approve_medium_rejects_y(bridge, tmp_path):
    job = bridge.submit({"command": "echo m > m.txt", "target_os": "linux"})
    code, _ = approve_pty(tmp_path / "home", job["job_id"], "y")
    assert code != 0
    assert bridge.status({"job_id": job["job_id"]})["status"] == "pending_approval"
    assert not (bridge.workspace / "m.txt").exists()


@pytest.mark.usefixtures("pretend_bash")
def test_approve_noninteractive_eof_refuses(bridge, tmp_path):
    job = bridge.submit({"command": "echo eof", "target_os": "linux"})
    proc = cli(tmp_path / "home", "approve", job["job_id"], stdin="y\n")
    assert proc.returncode != 0 and "NEEDS_INTERACTIVE" in proc.stderr
    assert bridge.status({"job_id": job["job_id"]})["status"] == "pending_approval"
    assert not any(e["event"] == "approved" for e in audit(bridge))


# -- uname and token ---------------------------------------------------------


def test_uname_translation():
    a = translate_command("uname -a", "linux", "windows")["translated_command"]
    assert "Win32_OperatingSystem" in a and a.count("{") == a.count("}")
    assert translate_command("uname -n", "linux", "windows")["translated_command"] == "$env:COMPUTERNAME"
    assert "Win32_OperatingSystem" in translate_command("uname", "linux", "windows")["translated_command"]
    assert translate_command("uname -a", "linux", "linux")["translated_command"] == "uname -a"


def test_rotate_token(bridge, tmp_path):
    first = ensure_token(bridge.root)
    second = rotate_token(bridge.root)
    assert first != second and ensure_token(bridge.root) == second and len(second) >= 32
    proc = cli(tmp_path / "home", "serve", "--rotate-token", stdin="")
    assert proc.returncode == 0 and "重新生成" in proc.stderr
    assert ensure_token(bridge.root) != second
