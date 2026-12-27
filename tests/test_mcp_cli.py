import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import safebox
from safebox import cli
from safebox.gateway import TOOL_FIELDS, Gateway
from safebox.mcp_server import TOOLS, McpServer


class Client:
    """Talks to a real mcp-serve process over pipes."""

    def __init__(self, home, task):
        env = {**os.environ, "PYTHONPATH": str(Path(safebox.__file__).parents[1])}
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "safebox", "--home", str(home), "mcp-serve", "--task", task],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.next_id = 0

    def raw(self, line: bytes):
        self.proc.stdin.write(line + b"\n")
        self.proc.stdin.flush()

    def reply(self):
        return json.loads(self.proc.stdout.readline())

    def request(self, method, params=None):
        self.next_id += 1
        self.raw(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}).encode())
        answer = self.reply()
        assert answer["id"] == self.next_id
        return answer

    def call(self, name, **arguments):
        result = self.request("tools/call", {"name": name, "arguments": arguments})["result"]
        envelope = result["structuredContent"]
        assert json.loads(result["content"][0]["text"]) == envelope
        assert set(envelope) == {"ok", "error_code", "data", "diagnostics", "remaining_steps"}
        assert result["isError"] is (not envelope["ok"])
        return envelope

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(10)
        self.proc.stdout.close()
        self.proc.stderr.close()


def test_mcp_end_to_end(gw, start, home, project):
    task = start(gw, step_budget=8)
    client = Client(home, task)
    try:
        hello = client.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {}})
        assert hello["result"]["protocolVersion"] == "2025-03-26"
        assert hello["result"]["serverInfo"]["name"] == "safebox" and "tools" in hello["result"]["capabilities"]
        client.raw(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')  # no answer expected
        assert client.request("ping")["result"] == {}
        names = [t["name"] for t in client.request("tools/list")["result"]["tools"]]
        assert names == [
            "list_files",
            "read_file",
            "patch_file",
            "run_command",
            "get_diff",
            "reset_workspace",
            "safebox_run",
            "safebox_diff",
            "safebox_rollback",
            "safebox_commit",
        ]

        assert client.call("list_files")["data"]["total"] == 5
        assert "a - b" in client.call("read_file", path="calc.py")["data"]["content"]
        assert client.call("patch_file", path="calc.py", edits=[{"old": "a - b", "new": "a + b"}])["ok"]
        assert client.call("patch_file", path="说明.md", content="中文 ✓\n")["ok"]
        run = client.call("run_command", profile="python-test", args=["-q"])
        assert run["ok"] and "1 passed" in run["data"]["stdout"] and run["data"]["stderr"] == ""
        assert client.call("get_diff")["data"]["added"] == ["说明.md"]
        assert client.call("run_command", profile="sh", args=["-c", "id"])["error_code"] == "UNKNOWN_PROFILE"
        last = client.call("reset_workspace")
        assert last["ok"] and last["remaining_steps"] == 0
        assert client.call("list_files")["error_code"] == "BUDGET_EXHAUSTED"
    finally:
        client.close()
    assert client.proc.returncode == 0
    assert "a - b" in (project / "calc.py").read_text()


def test_protocol_errors(gw, start):
    server = McpServer(gw, start(gw))
    lines = [
        b"{broken",
        b"[]",
        b'{"jsonrpc":"1.0","id":1,"method":"ping"}',
        b'{"jsonrpc":"2.0","id":2,"method":"nope"}',
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"approve"}}',
        b'{"jsonrpc":"2.0","id":4,"method":"ping","params":[]}',
        b"",
        b'{"jsonrpc":"2.0","method":"unknown/notice"}',
        b'{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}',
        b"[" * 100000,
    ]
    out = io.BytesIO()
    server.serve(io.BytesIO(b"\n".join(lines) + b"\n"), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    codes = [r["error"]["code"] for r in replies if "error" in r]
    assert codes == [-32700, -32600, -32600, -32601, -32602, -32602, -32700]
    assert [r["result"]["protocolVersion"] for r in replies if "result" in r] == ["2025-06-18"]


def test_oversized_message_does_not_break_the_stream(gw, start, monkeypatch):
    monkeypatch.setattr("safebox.mcp_server.MAX_LINE", 100)
    out = io.BytesIO()
    McpServer(gw, start(gw)).serve(io.BytesIO(b"x" * 1000 + b'\n{"jsonrpc":"2.0","id":1,"method":"ping"}\n'), out)
    first, second = map(json.loads, out.getvalue().splitlines())
    assert first["error"]["code"] == -32600 and second["result"] == {}


def test_published_schema_matches_enforced_fields():
    assert {t["name"]: set(t["inputSchema"]["properties"]) for t in TOOLS} == {
        k: set(v) for k, v in TOOL_FIELDS.items()
    }
    for tool in TOOLS:
        assert tool["inputSchema"]["required"] == [k for k, (_, need) in TOOL_FIELDS[tool["name"]].items() if need]


# -- command line -------------------------------------------------------------------------


@pytest.fixture
def run(home, capsys, monkeypatch):
    def _run(*args, answer=None):
        monkeypatch.setattr(cli, "_interactive", lambda: answer is not None)
        monkeypatch.setattr("builtins.input", lambda prompt: answer(prompt) if callable(answer) else answer)
        code = cli.main(["--home", str(home), *args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def test_cli_whole_flow(run, home, project):
    code, out, _ = run("init", str(project), "--adapter", "local", "--check", "python-test tests -q", answer="y")
    assert code == 0 and "- .env" in out and "不是安全隔离" in out
    gw = Gateway(home)
    task = gw.ledger.list_tasks()[0]["id"]
    assert run("status")[1].startswith(task)
    assert run("verify")[0] == 2  # nothing changed yet
    gw.call_tool(task, "patch_file", {"path": "note.txt", "content": "x"})
    code, out, _ = run("verify")
    assert code == 1 and "FAIL" in out
    gw.call_tool(task, "patch_file", {"path": "calc.py", "edits": [{"old": "a - b", "new": "a + b"}]})
    assert "+    return a + b" in run("diff")[1]
    assert run("verify")[0] == 0
    assert run("approve")[0] == 2, "no terminal, no approval"
    assert run("approve", answer="y")[0] == 1, "a plain y is not enough"
    assert "a - b" in (project / "calc.py").read_text()
    code, out, _ = run("approve", answer=lambda prompt: prompt.split("输入 ")[1][:8])
    assert code == 0 and "a + b" in (project / "calc.py").read_text()
    gw.close()
    code, out, _ = run("replay", task)
    assert code == 0 and "COMMITTED" in out and "一致" in out
    assert run("replay", task, "--json")[1] == run("replay", task, "--json")[1]


def test_cli_init_can_be_declined(run, home, project):
    assert run("init", str(project), "--adapter", "local", answer="n")[0] == 1
    assert run("init", str(project), "--adapter", "local")[0] == 2  # not interactive and no --yes
    gw = Gateway(home)
    assert gw.ledger.list_tasks() == []
    gw.close()


def test_cli_rollback_resume_and_ambiguity(run, project):
    for _ in range(2):
        run("init", str(project), "--adapter", "local", "--yes")
    code, _, err = run("rollback")
    assert code == 2 and "TASK_AMBIGUOUS" in err
    tasks = [line.split()[0] for line in run("status")[1].splitlines()]
    assert run("rollback", tasks[0])[0] == 0
    assert run("rollback", tasks[1], "--cancel")[0] == 0
    out = run("status")[1]
    assert "ROLLED_BACK" in out and "CANCELLED" in out
    assert run("resume", tasks[0])[0] == 2


def test_review_screen_cannot_be_repainted():
    shown = cli.clean("ok\x1b[2J\x1b[1;1Hfake\u202egnp.exe\r")
    assert "\x1b" not in shown and "\u202e" not in shown and "\\u001b" in shown


def test_replay_of_a_missing_ledger(run):
    code, _, err = run("replay", "x")
    assert code == 2 and "LEDGER_NOT_FOUND" in err
