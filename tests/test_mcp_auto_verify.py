import json

from conftest import fix_bug

from safebox import cli, gateway
from safebox.mcp_server import REPORT_TAIL, McpServer


def state(gw, task):
    return gw.ledger.get_task(task)["state"]


def steps(gw, task):
    return gw.ledger.get_task(task)["remaining_steps"]


def commit(gw, task):
    return McpServer(gw, task).session_tool("safebox_commit", {})


def unfixed_change(gw, task):
    result = gw.call_tool(task, "patch_file", {"path": "notes.txt", "content": "changed\n"})
    assert result["ok"], result


def test_commit_charges_exactly_one_step(gw, start):
    task = start(gw)
    fix_bug(gw, task)
    before = steps(gw, task)
    result = commit(gw, task)
    assert result["ok"], result
    assert result["remaining_steps"] == before - 1
    assert steps(gw, task) == before - 1
    assert gw.ledger.open_entry(task, "intent") is None


def test_failed_commit_allows_agent_to_fix_and_verify_again(gw, start, project):
    task = start(gw)
    unfixed_change(gw, task)
    before = steps(gw, task)
    failed = commit(gw, task)
    assert not failed["ok"] and failed["error_code"] == "VERIFICATION_FAIL", failed
    assert failed["data"]["verdict"] == "FAIL"
    assert failed["data"]["state"] == "RUNNING"
    assert failed["data"]["report"]["checks"]
    assert steps(gw, task) == before - 1

    patched = gw.call_tool(
        task, "patch_file", {"path": "calc.py", "edits": [{"old": "return a - b", "new": "return a + b"}]}
    )
    assert patched["ok"], patched
    assert state(gw, task) == "RUNNING"
    assert gw.ledger.open_entry(task, "intent") is None

    passed = commit(gw, task)
    assert passed["ok"] and passed["data"]["state"] == "AWAITING_APPROVAL", passed
    assert "return a - b" in (project / "calc.py").read_text()


def test_commit_with_no_steps_left_is_refused(gw, start, home):
    task = start(gw, step_budget=1)
    fix_bug(gw, task)
    result = commit(gw, task)
    assert not result["ok"] and result["error_code"] == "BUDGET_EXHAUSTED", result
    assert state(gw, task) == "RUNNING"
    assert steps(gw, task) == 0
    assert gw.ledger.get_snapshot(task, "candidate") is None
    assert gw.ledger.latest_verification(task) is None
    assert gw.ledger.open_entry(task, "intent") is None
    # A human can still verify in the terminal.
    assert cli.main(["--home", str(home), "verify", task]) == 0
    assert state(gw, task) == "AWAITING_APPROVAL"


def test_cli_verify_does_not_charge_steps(gw, start, home):
    task = start(gw)
    fix_bug(gw, task)
    before = steps(gw, task)
    assert cli.main(["--home", str(home), "verify", task]) == 0
    assert state(gw, task) == "AWAITING_APPROVAL"
    assert steps(gw, task) == before
    assert not [e for e in gw.ledger.events(task) if e["kind"] == "verify_done"]


def test_cli_replay_shows_verify_done(gw, start, home, capsys):
    task = start(gw)
    unfixed_change(gw, task)
    assert commit(gw, task)["error_code"] == "VERIFICATION_FAIL"
    fix_bug(gw, task)
    assert commit(gw, task)["ok"]
    capsys.readouterr()

    assert cli.main(["--home", str(home), "replay", task]) == 0
    text = capsys.readouterr().out
    done_lines = [line for line in text.splitlines() if "verify_done" in line]
    assert len(done_lines) == 2 and all("safebox_commit" in line for line in done_lines)

    assert cli.main(["--home", str(home), "replay", task, "--json"]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["consistent"] and record["final_state"] == "AWAITING_APPROVAL"
    done = [e for e in record["events"] if e["kind"] == "verify_done"]
    intents = [e for e in record["events"] if e["kind"] == "intent" and e["tool_name"] == "safebox_commit"]
    assert [e["ref_seq"] for e in done] == [e["seq"] for e in intents]
    assert [e["ok"] for e in done] == [False, True]


def test_repeated_commit_while_awaiting_approval_returns_pass(gw, start, project):
    task = start(gw)
    fix_bug(gw, task)
    first = commit(gw, task)
    assert first["ok"], first
    again = commit(gw, task)
    assert again["ok"] and again["error_code"] is None, again
    assert again["data"]["verdict"] == "PASS"
    assert again["data"]["state"] == "AWAITING_APPROVAL"
    assert again["data"]["committed"] is False
    assert again["data"]["tree_hash"] == first["data"]["tree_hash"]
    assert again["data"]["next"] == [f"safebox approve {task}"]
    assert f"safebox approve {task}" in again["diagnostics"]
    assert again["data"]["conflicts"] == [] and again["data"]["unsafe_host_paths"] == []
    assert again["remaining_steps"] == first["remaining_steps"]
    assert len([e for e in gw.ledger.events(task) if e["kind"] == "verification"]) == 1
    assert "return a - b" in (project / "calc.py").read_text()


def test_commit_shortens_report_but_ledger_keeps_full_output(gw, start, monkeypatch):
    task = start(gw)
    unfixed_change(gw, task)
    long_output = "a" * 100 + "b" * REPORT_TAIL
    report = {"checks": [{"passed": False, "stdout": long_output, "stderr": "short", "truncated": False}]}
    monkeypatch.setattr(gateway, "run_checks", lambda *args: ("FAIL", report))
    result = commit(gw, task)
    check = result["data"]["report"]["checks"][0]
    assert check["stdout"] == "b" * REPORT_TAIL
    assert check["stderr"] == "short" and check["truncated"] is True
    assert gw.ledger.latest_verification(task)["report"]["checks"][0]["stdout"] == long_output


def test_commit_verification_error_is_not_a_pass(gw, start, monkeypatch):
    task = start(gw)
    fix_bug(gw, task)
    monkeypatch.setattr(gateway, "run_checks", lambda *args: ("ERROR", {"checks": [], "error": "cannot start"}))
    result = commit(gw, task)
    assert not result["ok"] and result["error_code"] == "VERIFICATION_ERROR", result
    assert result["data"]["report"]["error"] == "cannot start"
    assert gw.ledger.open_entry(task, "intent") is None
