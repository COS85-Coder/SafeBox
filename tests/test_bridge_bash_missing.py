"""Windows without bash: linux-target bridge commands are refused clearly, never re-run as PowerShell."""

import os
import shutil

import pytest

from safebox import mcp_bridge
from safebox.errors import SafeBoxError
from safebox.mcp_bridge import LocalBridge, execution_argv


@pytest.fixture
def bridge(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    return LocalBridge(tmp_path / "home", ws)


@pytest.fixture
def no_bash(monkeypatch):
    real_which = shutil.which
    monkeypatch.setattr(
        mcp_bridge.shutil, "which", lambda cmd, *a, **k: None if cmd == "bash" else real_which(cmd, *a, **k)
    )


@pytest.fixture
def as_windows(monkeypatch):
    """Pretend to be Windows for the bridge module only (patching the global os.name breaks pathlib)."""
    monkeypatch.setattr(mcp_bridge.os, "name", "nt")


def audit_events(bridge):
    import json

    path = bridge.root / "audit.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


# -- the condition -----------------------------------------------------------


def test_bash_missing_condition(no_bash, monkeypatch):
    monkeypatch.setattr(mcp_bridge.os, "name", "nt")
    assert mcp_bridge._bash_missing_for("linux") is True
    assert mcp_bridge._bash_missing_for("windows") is False
    monkeypatch.setattr(mcp_bridge.os, "name", "posix")
    assert mcp_bridge._bash_missing_for("linux") is False


def test_bash_present_is_never_missing(pretend_bash, as_windows):
    assert mcp_bridge._bash_missing_for("linux") is False


# -- submit ------------------------------------------------------------------


def test_submit_linux_on_windows_without_bash_rejected_before_queueing(bridge, no_bash, as_windows):
    with pytest.raises(SafeBoxError) as info:
        bridge.submit({"command": "echo hi > ran.txt", "target_os": "linux"})
    assert info.value.code == "BASH_MISSING"
    assert "windows" in info.value.message
    assert bridge.store.all() == []
    assert not (bridge.workspace / "ran.txt").exists()
    rejected = [e for e in audit_events(bridge) if e["event"] == "rejected"]
    assert rejected and rejected[-1]["reasons"] == ["BASH_MISSING"]


def test_submit_linux_blocked_command_still_policy_rejected(bridge, no_bash, as_windows):
    with pytest.raises(SafeBoxError) as info:
        bridge.submit({"command": "cat .env", "target_os": "linux"})
    assert info.value.code == "POLICY_REJECTED"


def test_windows_target_still_queues_without_bash(bridge, no_bash):
    view = bridge.submit({"command": "echo hi > ran.txt", "target_os": "windows"})
    assert view["status"] == "pending_approval"
    assert bridge.store.load(view["job_id"])["target_os"] == "windows"


@pytest.mark.skipif(os.name == "nt", reason="needs a real POSIX platform")
def test_linux_target_still_queues_without_bash_off_windows(bridge, no_bash, monkeypatch):
    monkeypatch.setattr(mcp_bridge.os, "name", "posix")
    view = bridge.submit({"command": "echo hi", "target_os": "linux"})
    assert view["status"] == "pending_approval"


# -- execution ---------------------------------------------------------------


def test_execution_argv_linux_without_bash_refuses_on_windows(monkeypatch, as_windows):
    # even when PowerShell is installed, a linux command must not be handed to it
    monkeypatch.setattr(
        mcp_bridge.shutil, "which", lambda name, *a, **k: None if name == "bash" else f"C:/fake/{name}.exe"
    )
    with pytest.raises(SafeBoxError) as info:
        execution_argv("echo hi", "linux")
    assert info.value.code == "BASH_MISSING"


def test_execution_argv_linux_without_bash_falls_back_to_sh(no_bash, monkeypatch):
    monkeypatch.setattr(mcp_bridge.os, "name", "posix")
    assert execution_argv("echo hi", "linux") == ["/bin/sh", "-c", "echo hi"]


def test_execution_argv_linux_uses_bash_when_found(pretend_bash):
    assert execution_argv("echo hi", "linux") == ["/fake/bin/bash", "-c", "echo hi"]


def test_target_schema_mentions_bash():
    assert "bash" in mcp_bridge._TARGET["description"]
