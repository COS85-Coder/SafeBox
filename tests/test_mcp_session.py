import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import safebox
from safebox.gateway import Gateway

ROOT = str(Path(safebox.__file__).parents[1])

AGENT = """from pathlib import Path

Path("old.txt").unlink()
Path("calc.py").write_text("def add(a, b):\\n    return a + b\\n")
Path("notes.txt").write_text("written by the agent\\n")
print("agent script finished")
"""


class Session:
    """A real 'python -m safebox.mcp_server' process, spoken to over stdio."""

    def __init__(self, home, *args, module=True):
        env = {**os.environ, "PYTHONPATH": ROOT}
        cmd = (
            [sys.executable, "-m", "safebox.mcp_server"]
            if module
            else [str(Path(sys.executable).parent / "safebox-mcp")]
        )
        self.proc = subprocess.Popen(
            [*cmd, "--home", str(home), *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.next_id = 0

    def request(self, method, params=None):
        self.next_id += 1
        line = json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}})
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()
        answer = json.loads(self.proc.stdout.readline())
        assert answer["id"] == self.next_id
        return answer

    def notify(self, method):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}).encode() + b"\n")
        self.proc.stdin.flush()

    def call(self, name, **arguments):
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in reply, reply
        result = reply["result"]
        envelope = result["structuredContent"]
        assert json.loads(result["content"][0]["text"]) == envelope
        assert set(envelope) == {"ok", "error_code", "data", "diagnostics", "remaining_steps"}
        assert result["isError"] is (not envelope["ok"])
        return envelope

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(15)
        err = self.proc.stderr.read().decode("utf-8", "replace")
        self.proc.stdout.close()
        self.proc.stderr.close()
        return err


def snapshot(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def handshake(session):
    hello = session.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {}})
    assert hello["result"]["protocolVersion"] == "2025-06-18"
    assert hello["result"]["serverInfo"]["name"] == "safebox"
    session.notify("notifications/initialized")
    return [t["name"] for t in session.request("tools/list")["result"]["tools"]]


def agent_changes(gw, session, project):
    assert session.call("patch_file", path="agent_change.py", content=AGENT)["ok"]
    run = session.call("safebox_run", profile="python-script", args=["agent_change.py"])
    assert run["ok"], run
    assert "agent script finished" in run["data"]["stdout"]
    assert run["data"]["stderr"] == ""
    assert run["data"]["changes"]["deleted"] == ["old.txt"]
    assert run["data"]["changes"]["modified"] == ["calc.py"]
    assert run["data"]["changes"]["added"] == ["agent_change.py", "notes.txt"]
    diff = session.call("safebox_diff")
    assert diff["ok"]
    assert "-remove me" in diff["data"]["patch"] and "+    return a + b" in diff["data"]["patch"]
    return diff


def test_workspace_session_run_diff_rollback(home, project):
    before = snapshot(project)
    session = Session(home, "--workspace", str(project), "--adapter", "local")
    try:
        names = handshake(session)
        assert names[-4:] == ["safebox_run", "safebox_diff", "safebox_rollback", "safebox_commit"]
        agent_changes(None, session, project)
        assert snapshot(project) == before, "sandbox changes must not reach the host"
        back = session.call("safebox_rollback")
        assert back["ok"] and back["data"]["state"] == "ROLLED_BACK"
        after = session.call("safebox_diff")
        assert not after["ok"] and after["error_code"] == "INVALID_STATE"
    finally:
        err = session.close()
    assert session.proc.returncode == 0
    assert "serving task" in err
    assert snapshot(project) == before
    gw = Gateway(home)
    assert [t["state"] for t in gw.ledger.list_tasks()] == ["ROLLED_BACK"]
    gw.close()


def test_workspace_session_run_diff_commit_needs_a_human(home, project, monkeypatch):
    before = snapshot(project)
    session = Session(home, "--workspace", str(project), "--adapter", "local")
    try:
        handshake(session)
        agent_changes(None, session, project)
        commit = session.call("safebox_commit")
        assert commit["ok"] and commit["error_code"] is None, commit
        assert commit["data"]["committed"] is False
        assert commit["data"]["verdict"] == "PASS"
        assert commit["data"]["state"] == "AWAITING_APPROVAL"
        assert {"path": "old.txt", "action": "deleted"} in commit["data"]["changes"]
        assert "safebox approve" in commit["diagnostics"]
        assert snapshot(project) == before
    finally:
        session.close()

    # The human side still works afterwards: approve directly in a terminal, without a separate verify.
    from safebox import cli

    gw = Gateway(home)
    task = gw.ledger.list_tasks()[0]["id"]
    gw.close()
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: prompt.split("输入 ")[1][:8])
    assert cli.main(["--home", str(home), "approve", task]) == 0
    assert not (project / "old.txt").exists()
    assert "a + b" in (project / "calc.py").read_text()
    assert (project / "notes.txt").read_text() == "written by the agent\n"


def test_session_errors(home, project):
    session = Session(home, "--workspace", str(project), "--adapter", "local")
    try:
        handshake(session)
        unknown = session.request("tools/call", {"name": "safebox_approve", "arguments": {}})
        assert unknown["error"]["code"] == -32602
        bad = session.call("safebox_run", profile="sh", args=["-c", "id"])
        assert not bad["ok"] and bad["error_code"] == "UNKNOWN_PROFILE"
        shell = session.call("safebox_run", profile="python-script", args=["x.py; rm -rf /"])
        assert not shell["ok"]
        extra = session.call("safebox_diff", path=".")
        assert not extra["ok"] and extra["error_code"] == "INVALID_ARGS"
        listed = session.call("safebox_commit", force=True)
        assert not listed["ok"] and listed["error_code"] == "INVALID_ARGS"
        assert session.request("ping")["result"] == {}
    finally:
        session.close()
    assert (project / "old.txt").exists()


def test_workspace_reconnect_reuses_the_running_session(home, project):
    first = Session(home, "--workspace", str(project), "--adapter", "local")
    handshake(first)
    assert first.call("patch_file", path="note.txt", content="kept\n")["ok"]
    first.close()
    second = Session(home, "--workspace", str(project), "--adapter", "local")
    try:
        handshake(second)
        assert second.call("safebox_diff")["data"]["added"] == ["note.txt"]
    finally:
        second.close()
    gw = Gateway(home)
    assert len(gw.ledger.list_tasks()) == 1
    gw.close()


def test_bad_workspace_fails_before_serving(home, tmp_path):
    missing = tmp_path / "nope"
    proc = subprocess.run(
        [sys.executable, "-m", "safebox.mcp_server", "--home", str(home), "--workspace", str(missing)],
        input=b"",
        capture_output=True,
        env={**os.environ, "PYTHONPATH": ROOT},
        timeout=30,
    )
    assert proc.returncode == 2
    assert proc.stdout == b""
    assert b"WORKSPACE_INVALID" in proc.stderr


def test_console_script_entry_point(home, project):
    script = Path(sys.executable).parent / ("safebox-mcp.exe" if os.name == "nt" else "safebox-mcp")
    if not script.exists():
        pytest.skip("safebox-mcp console script is not installed")
    session = Session(home, "--workspace", str(project), "--adapter", "local", module=False)
    try:
        assert "safebox_commit" in handshake(session)
        assert session.call("safebox_diff")["ok"]
    finally:
        session.close()
