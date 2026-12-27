"""Regression tests for the three v0.1.2 fixes: malformed MCP input, init/recover race, --protect on reuse."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import CHECKS

import safebox
from safebox import ledger as L
from safebox.errors import SafeBoxError
from safebox.gateway import Gateway
from safebox.mcp_server import McpServer, _open_session

ROOT = str(Path(safebox.__file__).parents[1])


def serve_lines(server, messages):
    reader = io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in messages))
    writer = io.BytesIO()
    server.serve(reader, writer)
    return [json.loads(line) for line in writer.getvalue().splitlines()]


# -- 1. malformed MCP input must not kill serve() ---------------------------------------------------------


@pytest.mark.parametrize("bad_name", [["list_files"], {"name": "list_files"}, 7, None])
def test_unhashable_tool_name_gets_an_error_and_the_server_keeps_going(gw, start, bad_name):
    task = start(gw)
    replies = serve_lines(
        McpServer(gw, task),
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": bad_name}},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_files"}},
        ],
    )
    assert [r["id"] for r in replies] == [1, 2, 3]
    assert replies[0]["error"]["code"] == -32602
    assert replies[1]["result"] == {}
    assert replies[2]["result"]["isError"] is False


@pytest.mark.parametrize("bad_version", [["2025-06-18"], {"v": "2025-06-18"}, 2025])
def test_non_string_protocol_version_falls_back_and_the_server_keeps_going(gw, start, bad_version):
    task = start(gw)
    replies = serve_lines(
        McpServer(gw, task),
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": bad_version}},
            {"jsonrpc": "2.0", "id": 2, "method": ["ping"]},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ],
    )
    assert [r["id"] for r in replies] == [1, 2, 3]
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert replies[1]["error"]["code"] == -32600
    assert replies[2]["result"] == {}


def test_malformed_tool_name_over_stdio_does_not_stop_the_process(home, project):
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["list_files"]}},
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": {"x": 1}}},
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
    ]
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "safebox.mcp_server",
            "--home",
            str(home),
            "--workspace",
            str(project),
            "--adapter",
            "local",
        ],
        input=b"".join(json.dumps(m).encode() + b"\n" for m in lines),
        capture_output=True,
        env={**os.environ, "PYTHONPATH": ROOT},
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3]
    assert replies[0]["error"]["code"] == -32602
    assert replies[2]["result"] == {}


# -- 2. recover() must respect the lock held by a running init_task ---------------------------------------


def test_recover_leaves_a_task_alone_while_init_is_still_running(gw, project, home, monkeypatch):
    original = gw.ledger.create_task
    seen = {}

    def create_then_recover(*args, **kwargs):
        original(*args, **kwargs)
        # Another process starts up right after the CREATED row is written.
        other = Gateway(home)
        try:
            seen["flagged"] = other.recover()
            seen["state"] = other.ledger.get_task(args[0])["state"]
        finally:
            other.close()

    monkeypatch.setattr(gw.ledger, "create_task", create_then_recover)
    task = gw.init_task(project, checks=CHECKS, adapter="local")
    assert seen["flagged"] == []
    assert seen["state"] == L.CREATED
    assert gw.ledger.get_task(task)["state"] == L.RUNNING


def test_recover_still_fails_a_created_task_whose_init_died(gw, project):
    # Simulate a crash during init: a CREATED row with nobody holding its lock.
    stale = "deadbeef"
    gw.ledger.create_task(stale, project, "local", {"checks": CHECKS}, 10, 3600)
    assert stale in [t["id"] for t in gw.recover()]
    assert gw.ledger.get_task(stale)["state"] == L.FAILED


# -- 3. reusing a --workspace session must not silently drop --protect ------------------------------------


class Args:
    def __init__(self, workspace, protect=(), new=False, adapter="local"):
        self.task = None
        self.workspace = str(workspace)
        self.protect = list(protect)
        self.new = new
        self.adapter = adapter


def test_reuse_refuses_protect_paths_the_running_session_does_not_have(gw, project):
    first = _open_session(gw, Args(project))
    assert gw.ledger.get_task(first)["config"]["protected"] == []
    with pytest.raises(SafeBoxError) as err:
        _open_session(gw, Args(project, protect=["tests"]))
    assert err.value.code == "SESSION_CONFIG_MISMATCH"
    assert "--new" in err.value.message
    assert gw.ledger.get_task(first)["config"]["protected"] == []
    assert len(gw.ledger.list_tasks()) == 1
    # --new still starts a separate session that does protect the path.
    fresh = _open_session(gw, Args(project, protect=["tests"], new=True))
    assert fresh != first
    assert gw.ledger.get_task(fresh)["config"]["protected"] == ["tests"]


def test_reuse_accepts_protect_paths_already_covered(gw, project):
    first = _open_session(gw, Args(project, protect=["tests"]))
    assert _open_session(gw, Args(project)) == first
    assert _open_session(gw, Args(project, protect=["tests"])) == first
    assert _open_session(gw, Args(project, protect=["tests/", "tests\\test_calc.py"])) == first
    assert len(gw.ledger.list_tasks()) == 1


def test_reuse_mismatch_exits_before_serving_over_stdio(home, project):
    env = {**os.environ, "PYTHONPATH": ROOT}
    base = [sys.executable, "-m", "safebox.mcp_server", "--home", str(home), "--workspace", str(project)]
    first = subprocess.run([*base, "--adapter", "local"], input=b"", capture_output=True, env=env, timeout=60)
    assert first.returncode == 0
    again = subprocess.run(
        [*base, "--adapter", "local", "--protect", "tests"], input=b"", capture_output=True, env=env, timeout=60
    )
    assert again.returncode == 2
    assert b"SESSION_CONFIG_MISMATCH" in again.stderr
    gw = Gateway(home)
    tasks = gw.ledger.list_tasks()
    gw.close()
    assert len(tasks) == 1 and tasks[0]["config"]["protected"] == []
