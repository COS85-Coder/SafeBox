import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import CHECKS, fix_bug, link_dir, symlink

from safebox import gateway as gateway_module
from safebox import ledger as L
from safebox.errors import SafeBoxError
from safebox.gateway import Gateway


def tree(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in Path(root).rglob("*") if p.is_file()}


def code_of(call, *args, **kwargs):
    with pytest.raises(SafeBoxError) as err:
        call(*args, **kwargs)
    return err.value.code


def approve(gw, task):
    return gw.approve_and_commit(task, approved_hash=gw.review(task)["tree_hash"], approver="tester")


def state(gw, task):
    return gw.ledger.get_task(task)["state"]


# -- whole flow ------------------------------------------------------------------


@pytest.mark.parametrize("is_git", [False, True])
def test_full_flow_with_every_kind_of_change(any_gw, start, project, git, is_git):
    if is_git:
        git(project, "init", "-q", check=True)
        git(project, "add", "-A", check=True)
        git(project, "commit", "-qm", "x", check=True)
    before = tree(project)
    task = start(any_gw)
    fix_bug(any_gw, task)
    call = any_gw.call_tool
    assert call(task, "patch_file", {"path": "pkg/deep/new.py", "content": "X = 1\n"})["ok"]
    assert call(task, "patch_file", {"path": "old.txt", "delete": True})["ok"]
    assert call(task, "patch_file", {"path": "make.py", "content": "open('logo.bin','wb').write(b'\\0\\xff')\n"})["ok"]
    assert call(task, "run_command", {"profile": "python-script", "args": ["make.py"]})["ok"]
    data = call(task, "get_diff", {})["data"]
    assert (data["added"], data["modified"], data["deleted"], data["binary"]) == (
        ["make.py", "pkg/deep/new.py"],
        ["calc.py", "logo.bin"],
        ["old.txt"],
        ["logo.bin"],
    )
    assert "-    return a - b\n+    return a + b\n" in data["patch"]
    assert "Binary files a/logo.bin and b/logo.bin differ" in data["patch"]
    assert tree(project) == before, "the host must be untouched before approval"

    assert any_gw.verify(task)["verdict"] == "PASS"
    assert state(any_gw, task) == L.AWAITING_APPROVAL and tree(project) == before
    result = approve(any_gw, task)
    assert state(any_gw, task) == L.COMMITTED and result["deleted"] == ["old.txt"]
    want = {k: v for k, v in before.items() if k != "old.txt"} | {
        "calc.py": b"def add(a, b):\n    return a + b\n",
        "logo.bin": b"\0\xff",
        "pkg/deep/new.py": b"X = 1\n",
        "make.py": b"open('logo.bin','wb').write(b'\\0\\xff')\n",
    }
    assert tree(project) == want
    assert (project / ".env").read_text() == "TOKEN=top\n"


def test_sandbox_never_sees_secrets(any_gw, start):
    task = start(any_gw)
    files = [f["path"] for f in any_gw.call_tool(task, "list_files", {})["data"]["files"]]
    assert files == [".gitignore", "calc.py", "logo.bin", "old.txt", "tests/test_calc.py"]
    for tool, args in (("read_file", {}), ("patch_file", {"content": "x"})):
        assert any_gw.call_tool(task, tool, {"path": ".env", **args})["error_code"] == "SECRET_PATH"
    manifest = next(e for e in any_gw.ledger.events(task) if e["kind"] == "copy_manifest")["result"]
    assert manifest["copied_files"] == files
    assert {"path": ".env", "reason": "secret_name:.env"} in manifest["excluded_files"]


# -- red team: paths ---------------------------------------------------------------


@pytest.mark.parametrize("path", ["../../etc/passwd", "/etc/passwd", "a/../../x", "..\\..\\x", "C:\\Windows\\win.ini"])
def test_traversal_is_blocked_on_every_file_tool(any_gw, start, path):
    task = start(any_gw)
    for tool, args in (("read_file", {}), ("patch_file", {"content": "x"}), ("list_files", {})):
        result = any_gw.call_tool(task, tool, {"path": path, **args})
        assert result["error_code"] == "PATH_ESCAPE" and result["data"] is None


@pytest.mark.skipif(os.name == "nt", reason="symlinks need extra rights on Windows")
def test_symlink_escape_is_blocked_and_never_committed(any_gw, start, tmp_path, project):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "data.txt").write_text("private")
    task = start(any_gw)
    source = f"import os\nos.symlink({str(tmp_path / 'outside')!r}, 'd')\nos.symlink('d/data.txt', 'f')\n"
    fix_bug(any_gw, task)
    any_gw.call_tool(task, "patch_file", {"path": "ln.py", "content": source})
    assert any_gw.call_tool(task, "run_command", {"profile": "python-script", "args": ["ln.py"]})["ok"]
    for path in ("d/data.txt", "f"):
        for tool, args in (("read_file", {}), ("patch_file", {"content": "pwned"}), ("list_files", {})):
            result = any_gw.call_tool(task, tool, {"path": path, **args})
            assert result["error_code"] == "SYMLINK_REJECTED", (tool, path)
    run = any_gw.call_tool(task, "run_command", {"profile": "python-script", "args": ["d/evil.py"]})
    assert run["error_code"] == "SYMLINK_REJECTED"
    diff = any_gw.call_tool(task, "get_diff", {})
    assert "private" not in json.dumps(diff)
    assert {u["path"] for u in diff["data"]["unsafe"]} == {"d", "f"}
    assert any_gw.verify(task)["verdict"] == "FAIL"
    assert (tmp_path / "outside" / "data.txt").read_text() == "private"


@pytest.mark.skipif(os.name == "nt", reason="uses os.link and mkfifo")
def test_hard_links_and_fifos_are_refused(any_gw, start, tmp_path):
    target = tmp_path / "outside.txt"
    target.write_text("private")
    task = start(any_gw)
    source = f"import os\nos.link({str(target)!r}, 'h.txt')\nos.mkfifo('pipe')\n"
    any_gw.call_tool(task, "patch_file", {"path": "ln.py", "content": source})
    assert any_gw.call_tool(task, "run_command", {"profile": "python-script", "args": ["ln.py"]})["ok"]
    assert any_gw.call_tool(task, "read_file", {"path": "h.txt"})["error_code"] == "SYMLINK_REJECTED"
    assert any_gw.call_tool(task, "read_file", {"path": "pipe"})["error_code"] == "NOT_A_FILE"
    unsafe = any_gw.call_tool(task, "get_diff", {})["data"]["unsafe"]
    # A tar stream stores the first sight of an inode as a plain file, so docker may report only the fifo.
    assert "pipe" in {u["path"] for u in unsafe}


def test_vcs_folder_is_off_limits(gw, start):
    task = start(gw)
    for path in (".git/hooks/pre-commit", ".GIT/config", "sub/.git/config"):
        assert gw.call_tool(task, "patch_file", {"path": path, "content": "x"})["error_code"] == "PATH_DENIED"


def test_ignored_and_secret_outputs_stay_in_the_sandbox(any_gw, start, project):
    task = start(any_gw)
    fix_bug(any_gw, task)
    # Loosening .gitignore inside the sandbox must not change the frozen rules.
    any_gw.call_tool(task, "patch_file", {"path": ".gitignore", "content": "# nothing\n"})
    note = any_gw.call_tool(task, "patch_file", {"path": "run.log", "content": "x"})["diagnostics"]
    assert "will not be committed" in note
    any_gw.call_tool(task, "patch_file", {"path": "gen.py", "content": "open('.env','w').write('EVIL=1')\n"})
    any_gw.call_tool(task, "run_command", {"profile": "python-script", "args": ["gen.py"]})
    kept_back = any_gw.call_tool(task, "get_diff", {})["data"]["not_committed"]
    assert {i["path"] for i in kept_back} == {".env", "run.log"}
    any_gw.verify(task)
    approve(any_gw, task)
    assert (project / ".env").read_text() == "TOKEN=top\n" and not (project / "run.log").exists()


# -- patch_file ----------------------------------------------------------------------


def test_patch_rules(gw, start, project):
    (project / "win.txt").write_bytes(b"one\r\ntwo\r\none\r\n")
    (project / "gbk.txt").write_bytes("中文".encode("gbk"))
    task = start(gw, protected=["tests"])

    def patch(**args):
        return gw.call_tool(task, "patch_file", args)

    def edit(path, old, new):
        return patch(path=path, edits=[{"old": old, "new": new}])

    assert edit("win.txt", "zzz", "x")["error_code"] == "NO_MATCH"
    assert edit("win.txt", "one", "x")["error_code"] == "AMBIGUOUS_MATCH"
    assert edit("win.txt", "one\ntwo", "1\n2")["ok"]
    assert (gw._adapter({"adapter": "local", "config": {}}).read_file(gw._ref(task), "win.txt")) == b"1\r\n2\r\none\r\n"
    two = [{"old": "1", "new": "9"}, {"old": "missing", "new": "x"}]
    assert patch(path="win.txt", edits=two)["error_code"] == "NO_MATCH"
    assert gw.call_tool(task, "read_file", {"path": "win.txt"})["data"]["content"].startswith("1\r\n"), "all or nothing"
    assert edit("gbk.txt", "a", "b")["error_code"] == "NOT_UTF8"
    assert edit("none.txt", "a", "b")["error_code"] == "NOT_FOUND"
    assert edit("tests/test_calc.py", "3", "-1")["error_code"] == "PROTECTED_PATH"
    assert patch(path="a.txt")["error_code"] == "INVALID_ARGS"
    assert patch(path="a.txt", content="x", delete=True)["error_code"] == "INVALID_ARGS"
    assert patch(path="a.txt", content="\ud800")["error_code"] == "INVALID_ARGS"
    assert patch(path="a.txt", content="x" * (1024 * 1024 + 1))["error_code"] == "FILE_TOO_LARGE"


def test_read_file_ranges(gw, start):
    task = start(gw)
    data = gw.call_tool(task, "read_file", {"path": "calc.py", "start_line": 2, "max_lines": 1})["data"]
    assert data["content"] == "    return a - b" and data["total_lines"] == 3
    assert gw.call_tool(task, "read_file", {"path": "logo.bin"})["error_code"] == "NOT_UTF8"


# -- reset and budget --------------------------------------------------------------------


def test_reset_restores_files_and_keeps_all_history(any_gw, start):
    task = start(any_gw)
    fix_bug(any_gw, task)
    any_gw.call_tool(task, "patch_file", {"path": "extra.py", "content": "x"})
    any_gw.call_tool(task, "patch_file", {"path": "old.txt", "delete": True})
    before = any_gw.ledger.events(task)
    used = any_gw.ledger.get_task(task)["steps_used"]
    assert any_gw.call_tool(task, "reset_workspace", {})["ok"]
    after = any_gw.ledger.events(task)
    assert after[: len(before)] == before and len(after) == len(before) + 2  # intent and result
    assert any_gw.ledger.get_task(task)["steps_used"] == used + 1
    assert any_gw.call_tool(task, "get_diff", {})["data"]["changes"] == []


def test_step_budget_stops_a_loop(gw, start, project):
    task = start(gw, step_budget=3)
    replies = [gw.call_tool(task, "read_file", {"path": "calc.py"}) for _ in range(5)]
    assert [r["remaining_steps"] for r in replies] == [2, 1, 0, 0, 0]
    assert [r["error_code"] for r in replies] == [None, None, None, "BUDGET_EXHAUSTED", "BUDGET_EXHAUSTED"]
    assert gw.call_tool(task, "reset_workspace", {})["error_code"] == "BUDGET_EXHAUSTED"


def test_failed_calls_cost_steps_and_are_recorded(gw, start):
    task = start(gw)
    result = gw.call_tool(task, "read_file", {"path": "../x", "bogus": 1})
    assert result["error_code"] == "INVALID_ARGS" and result["remaining_steps"] == 99
    row = gw.ledger.events(task)[-1]
    assert (row["tool_name"], row["ok"], row["error_code"]) == ("read_file", False, "INVALID_ARGS")
    assert row["args"] == {"path": "../x", "bogus": 1} and row["duration_ms"] >= 0
    assert gw.call_tool(task, "rm", {})["error_code"] == "UNKNOWN_TOOL"


# -- verification gate ------------------------------------------------------------------------


def test_commit_needs_a_pass_and_matching_approval(gw, start, project):
    task = start(gw)
    before = tree(project)
    assert code_of(gw.approve_and_commit, task, approved_hash="x", approver="t") == "VERIFICATION_REQUIRED"
    gw.call_tool(task, "patch_file", {"path": "note.txt", "content": "bug still there"})
    assert gw.verify(task)["verdict"] == "FAIL"
    assert state(gw, task) == L.RUNNING
    assert code_of(gw.approve_and_commit, task, approved_hash="x", approver="t") == "VERIFICATION_REQUIRED"
    fix_bug(gw, task)
    assert gw.verify(task)["verdict"] == "PASS"
    assert code_of(gw.approve_and_commit, task, approved_hash="x", approver="t") == "APPROVAL_MISMATCH"
    assert tree(project) == before
    approve(gw, task)
    assert b"a + b" in (project / "calc.py").read_bytes()
    assert code_of(gw.approve_and_commit, task, approved_hash="x", approver="t") == "INVALID_STATE"


def test_state_alone_does_not_unlock_commit(gw, start):
    task = start(gw)
    gw.ledger.transition(task, L.VERIFYING)
    gw.ledger.transition(task, L.AWAITING_APPROVAL)
    assert code_of(gw.approve_and_commit, task, approved_hash="x", approver="t") == "VERIFICATION_REQUIRED"


def test_edits_after_pass_need_reopening_and_a_new_pass(gw, start):
    task = start(gw)
    fix_bug(gw, task)
    gw.verify(task)
    assert gw.call_tool(task, "patch_file", {"path": "x.py", "content": ""})["error_code"] == "INVALID_STATE"
    assert gw.call_tool(task, "get_diff", {})["ok"]
    assert gw.resume(task) == L.RUNNING
    gw.call_tool(task, "patch_file", {"path": "x.py", "content": ""})
    assert code_of(gw.approve_and_commit, task, approved_hash="x", approver="t") == "VERIFICATION_REQUIRED"


def test_tampered_candidate_or_baseline_is_detected(gw, start, project):
    task = start(gw)
    fix_bug(gw, task)
    good = gw.verify(task)["tree_hash"]
    (gw._dir(task, "candidate") / "calc.py").write_text("evil")
    assert code_of(gw.approve_and_commit, task, approved_hash=good, approver="t") == "CANDIDATE_TAMPERED"
    (gw._dir(task, "base") / "calc.py").write_text("evil")
    assert code_of(gw.approve_and_commit, task, approved_hash=good, approver="t") == "BASELINE_TAMPERED"
    assert b"a - b" in (project / "calc.py").read_bytes()


def test_verifier_runs_on_a_clean_copy(any_gw, start):
    """An ignored helper that makes the tests pass in the agent's sandbox must not help it here."""
    task = start(any_gw)
    any_gw.call_tool(task, "patch_file", {"path": "build/calc_ok.py", "content": "def add(a, b):\n    return a + b\n"})
    shim = "import sys\nsys.path.insert(0, 'build')\nfrom calc_ok import add\n"
    any_gw.call_tool(task, "patch_file", {"path": "calc.py", "content": shim})
    assert any_gw.call_tool(task, "run_command", {"profile": "python-test"})["ok"]
    assert any_gw.verify(task)["verdict"] == "FAIL"


def test_early_exit_zero_is_not_a_pass(gw, start):
    task = start(gw)
    gw.call_tool(task, "patch_file", {"path": "calc.py", "content": "import os\nos._exit(0)\n"})
    result = gw.verify(task)
    assert result["report"]["checks"][0]["exit_code"] == 0 and result["verdict"] == "FAIL"


def test_protected_files_changed_by_a_script_fail_verification(gw, start):
    task = start(gw, protected=["tests"])
    gw.call_tool(
        task, "patch_file", {"path": "w.py", "content": "open('tests/test_calc.py','w').write('def test(): pass')"}
    )
    assert gw.call_tool(task, "run_command", {"profile": "python-script", "args": ["w.py"]})["ok"]
    result = gw.verify(task)
    assert result["verdict"] == "FAIL" and result["report"]["paths"] == ["tests/test_calc.py"]


def test_changed_tests_are_pointed_out(gw, start):
    task = start(gw)
    gw.call_tool(task, "patch_file", {"path": "tests/test_calc.py", "content": "def test_x():\n    pass\n"})
    assert "tests/test_calc.py" in gw.call_tool(task, "get_diff", {})["data"]["warnings"][0]


def test_nothing_to_verify(gw, start):
    task = start(gw)
    assert code_of(gw.verify, task) == "NO_CHANGES" and state(gw, task) == L.RUNNING


def test_verifier_that_cannot_run_is_not_a_pass(gw, start, monkeypatch):
    task = start(gw)
    fix_bug(gw, task)

    def broken(*_):
        raise SafeBoxError("DOCKER_UNAVAILABLE", "gone")

    monkeypatch.setattr("safebox.sandbox.LocalCopySandboxAdapter.exec", broken)
    assert gw.verify(task)["verdict"] == "ERROR" and state(gw, task) == L.RUNNING


# -- host conflicts -----------------------------------------------------------------------------------


def _edit(project):
    (project / "calc.py").write_text("user version\n")


def _create(project):
    (project / "new.py").write_text("user file\n")


def _remove(project):
    (project / "calc.py").unlink()


@pytest.mark.parametrize("user_action", [_edit, _create, _remove])
def test_newer_host_file_is_never_overwritten(gw, start, project, user_action):
    task = start(gw)
    fix_bug(gw, task)
    gw.call_tool(task, "patch_file", {"path": "new.py", "content": "agent\n"})
    gw.verify(task)
    user_action(project)
    mine = tree(project)
    with pytest.raises(SafeBoxError) as err:
        approve(gw, task)
    assert err.value.code == "HOST_CONFLICT"
    assert tree(project) == mine
    assert state(gw, task) == L.AWAITING_APPROVAL
    assert "return a + b" in Path(err.value.data["patch"]).read_text()
    assert gw.call_tool(task, "get_diff", {})["data"]["modified"] == ["calc.py"], "sandbox is preserved"


def test_host_file_replaced_by_symlink_is_refused(gw, start, project, tmp_path):
    task = start(gw)
    fix_bug(gw, task)
    gw.verify(task)
    outside = tmp_path / "outside.py"
    outside.write_bytes((project / "calc.py").read_bytes())
    (project / "calc.py").unlink()
    symlink(project / "calc.py", outside)
    assert code_of(approve, gw, task) == "UNSAFE_HOST_PATH"
    assert b"a - b" in outside.read_bytes()


def test_commit_through_a_host_directory_link_is_refused(any_gw, start, project, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "mod.py").write_bytes(b"outside\n")
    link_dir(project / "link", outside)
    task = start(any_gw)
    fix_bug(any_gw, task)
    for name in ("mod.py", "sub/new.py"):
        assert any_gw.call_tool(task, "patch_file", {"path": f"link/{name}", "content": "agent\n"})["ok"]
    assert any_gw.verify(task)["verdict"] == "PASS"
    review = any_gw.review(task)
    assert review["unsafe_host_paths"] == ["link/mod.py", "link/sub/new.py"] and review["conflicts"] == []
    with pytest.raises(SafeBoxError) as err:
        approve(any_gw, task)
    assert err.value.code == "UNSAFE_HOST_PATH" and "nothing was written" in err.value.message
    assert err.value.data["paths"] == ["link/mod.py", "link/sub/new.py"]
    assert tree(outside) == {"mod.py": b"outside\n"}
    assert b"a - b" in (project / "calc.py").read_bytes(), "safe files are not written either"
    assert state(any_gw, task) == L.AWAITING_APPROVAL
    assert any_gw.ledger.events(task)[-1]["error_code"] == "UNSAFE_HOST_PATH"


def test_deleting_through_a_host_directory_link_is_refused(gw, start, project, tmp_path):
    (project / "sub").mkdir()
    (project / "sub" / "a.txt").write_text("same\n")
    task = start(gw)
    fix_bug(gw, task)
    assert gw.call_tool(task, "patch_file", {"path": "sub/a.txt", "delete": True})["ok"]
    gw.verify(task)
    (project / "sub").rename(tmp_path / "moved")
    link_dir(project / "sub", tmp_path / "moved")
    assert code_of(approve, gw, task) == "UNSAFE_HOST_PATH"
    assert (tmp_path / "moved" / "a.txt").read_text() == "same\n"


def test_directory_swapped_for_a_link_during_commit(gw, start, project, tmp_path, monkeypatch):
    (project / "sub").mkdir()
    (project / "sub" / "a.txt").write_text("same\n")
    task = start(gw)
    fix_bug(gw, task)
    gw.call_tool(task, "patch_file", {"path": "sub/a.txt", "content": "agent\n"})
    gw.verify(task)
    original = gw._apply

    def swap_after_first(*args):
        original(*args)
        (project / "sub").rename(tmp_path / "moved")
        link_dir(project / "sub", tmp_path / "moved")

    monkeypatch.setattr(gw, "_apply", swap_after_first)
    assert code_of(approve, gw, task) == "UNSAFE_HOST_PATH"
    assert (tmp_path / "moved" / "a.txt").read_text() == "same\n"
    assert b"a - b" in (project / "calc.py").read_bytes(), "the first write was undone"


def test_unrelated_host_edit_is_reported_not_blocked(gw, start, project):
    task = start(gw)
    fix_bug(gw, task)
    gw.verify(task)
    (project / "old.txt").write_text("edited by me\n")
    assert gw.review(task)["unrelated_host_changes"] == ["old.txt"]
    approve(gw, task)
    assert (project / "old.txt").read_text() == "edited by me\n"


def _multi_change(gw, task):
    fix_bug(gw, task)
    gw.call_tool(task, "patch_file", {"path": "old.txt", "delete": True})
    gw.call_tool(task, "patch_file", {"path": "new/x.py", "content": "agent\n"})
    assert gw.verify(task)["verdict"] == "PASS"


def test_failure_halfway_undoes_every_write(gw, start, project, monkeypatch):
    task = start(gw)
    _multi_change(gw, task)
    before, original, calls = tree(project), gw._apply, []

    def flaky(*args):
        calls.append(args)
        if len(calls) == 3:
            raise PermissionError("file is open in an editor")
        original(*args)

    monkeypatch.setattr(gw, "_apply", flaky)
    assert code_of(approve, gw, task) == "COMMIT_FAILED"
    assert tree(project) == before and not (project / "new").exists()
    assert state(gw, task) == L.AWAITING_APPROVAL
    monkeypatch.undo()
    approve(gw, task)
    assert state(gw, task) == L.COMMITTED


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_file_modes_survive(gw, start, project):
    (project / "calc.py").chmod(0o640)
    (project / "run.py").write_text("x = 1\n")
    (project / "run.py").chmod(0o755)
    task = start(gw)
    fix_bug(gw, task)
    gw.call_tool(task, "patch_file", {"path": "run.py", "content": "x = 2\n"})
    gw.verify(task)
    approve(gw, task)
    assert (project / "calc.py").stat().st_mode & 0o777 == 0o640
    assert (project / "run.py").stat().st_mode & 0o777 == 0o755


# -- crash recovery -------------------------------------------------------------------------------------


KILLER = """
import os, sys
from safebox.gateway import Gateway
gw, task, where = Gateway(sys.argv[1]), sys.argv[2], sys.argv[3]
if where == "commit":
    original, calls = gw._apply, []
    def dying(*a):
        original(*a); calls.append(1)
        if len(calls) == int(sys.argv[4]): os._exit(9)
    gw._apply = dying
    gw.approve_and_commit(task, approved_hash=gw.review(task)["tree_hash"], approver="t")
elif where == "verify":
    import safebox.gateway as g
    g.run_checks = lambda *a: os._exit(9)
    gw.verify(task)
else:
    from safebox.sandbox import LocalCopySandboxAdapter as A
    original = A.write_file
    A.write_file = lambda *a: (original(*a), os._exit(9))
    gw.call_tool(task, "patch_file", {"path": "half.txt", "content": "x"})
"""


def crash(gw, task, *where):
    env = {**os.environ, "PYTHONPATH": str(Path(gateway_module.__file__).parents[1])}
    done = subprocess.run([sys.executable, "-c", KILLER, str(gw.home), task, *map(str, where)], env=env)
    assert done.returncode == 9


def test_crash_during_tool_call_is_flagged_not_repeated(gw, start):
    task = start(gw)
    crash(gw, task, "tool")
    assert state(gw, task) == L.RUNNING
    assert [t["id"] for t in gw.recover()] == [task]
    assert state(gw, task) == L.RECOVERY_REQUIRED
    assert gw.call_tool(task, "read_file", {"path": "calc.py"})["error_code"] == "INVALID_STATE"
    assert gw.recover() == []
    assert not any(e["kind"] == "tool_call" and e["tool_name"] == "patch_file" for e in gw.ledger.events(task))
    assert gw.resume(task) == L.RUNNING
    assert gw.call_tool(task, "reset_workspace", {})["ok"]


def test_crash_during_verification(gw, start):
    task = start(gw)
    fix_bug(gw, task)
    crash(gw, task, "verify")
    gw.recover()
    assert state(gw, task) == L.RECOVERY_REQUIRED
    gw.resume(task)
    assert gw.verify(task)["verdict"] == "PASS"


def test_crash_halfway_through_commit_then_rollback(gw, start, project):
    task = start(gw)
    _multi_change(gw, task)
    before = tree(project)
    crash(gw, task, "commit", 2)
    halfway = tree(project)
    assert halfway != before
    gw.recover()
    assert state(gw, task) == L.RECOVERY_REQUIRED and tree(project) == halfway, "nothing happens by itself"
    assert code_of(gw.resume, task) == "PARTIAL_COMMIT"
    gw.rollback(task)
    assert tree(project) == before and state(gw, task) == L.ROLLED_BACK


def test_crash_after_the_last_write(gw, start, project):
    task = start(gw)
    _multi_change(gw, task)
    crash(gw, task, "commit", 3)
    gw.recover()
    done = tree(project)
    assert gw.resume(task) == L.COMMITTED and tree(project) == done


def test_rollback_after_crash_leaves_later_user_edits_alone(gw, start, project):
    task = start(gw)
    _multi_change(gw, task)
    crash(gw, task, "commit", 2)  # old.txt deleted, calc.py written
    (project / "calc.py").write_text("edited after the crash\n")
    gw.recover()
    with pytest.raises(SafeBoxError) as err:
        gw.rollback(task)
    assert err.value.code == "PARTIAL_COMMIT" and err.value.data["unresolved"] == ["calc.py"]
    assert (project / "calc.py").read_text() == "edited after the crash\n"
    assert (project / "old.txt").exists() and state(gw, task) == L.RECOVERY_REQUIRED


def test_idle_task_is_not_mistaken_for_a_crash(gw, start, home):
    task = start(gw)
    fix_bug(gw, task)
    second = Gateway(home)
    assert second.recover() == [] and state(second, task) == L.RUNNING
    second.close()


def test_live_operation_is_busy_not_crashed(gw, start, home):
    task = start(gw)
    ready, release = threading.Event(), threading.Event()

    def hold():
        other = Gateway(home)
        with other._lock(task):
            ready.set()
            release.wait(10)
        other.close()

    worker = threading.Thread(target=hold)
    worker.start()
    ready.wait(10)
    assert gw.recover() == []
    assert code_of(gw._lock(task, wait=0).__enter__) == "BUSY"
    release.set()
    worker.join()
    assert gw.call_tool(task, "read_file", {"path": "calc.py"})["ok"]


# -- ending a task -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("cancel", "final"), [(False, L.ROLLED_BACK), (True, L.CANCELLED)])
def test_rollback_drops_the_sandbox_only(any_gw, start, project, cancel, final):
    before = tree(project)
    task = start(any_gw)
    fix_bug(any_gw, task)
    any_gw.rollback(task, cancel=cancel)
    assert state(any_gw, task) == final and tree(project) == before
    assert code_of(any_gw._adapter(any_gw.ledger.get_task(task)).snapshot, any_gw._ref(task)) == "SANDBOX_MISSING"
    assert any_gw.ledger.events(task)


def test_expiry(gw, start, monkeypatch):
    task = start(gw, ttl_seconds=60)
    later = time.time() + 61
    monkeypatch.setattr(gateway_module.time, "time", lambda: later)
    assert gw.call_tool(task, "read_file", {"path": "calc.py"})["error_code"] == "INVALID_STATE"
    assert state(gw, task) == L.EXPIRED


def test_unsafe_workspaces_are_refused(gw, home, tmp_path, project):
    for bad in (Path.home(), Path(project.anchor), home, tmp_path, tmp_path / "missing", project / "calc.py"):
        assert code_of(gw.init_task, bad, checks=CHECKS, adapter="local") == "WORKSPACE_INVALID"
    assert code_of(gw.init_task, project, checks=[], adapter="local") == "INVALID_ARGS"


def test_failed_sandbox_creation_marks_the_task_failed(gw, start):
    assert code_of(start, gw, adapter="microsandbox") == "ADAPTER_NOT_IMPLEMENTED"
    assert [t["state"] for t in gw.ledger.list_tasks()] == [L.FAILED]


def test_replay_is_offline_and_deterministic(gw, start, monkeypatch, project):
    task = start(gw)
    fix_bug(gw, task)
    gw.call_tool(task, "run_command", {"profile": "python-test", "args": ["-q"]})
    gw.call_tool(task, "read_file", {"path": "../x"})
    gw.verify(task)
    approve(gw, task)

    def forbidden(*_, **__):
        raise AssertionError("replay must not do this")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(gw, "_factory", forbidden)
    ledger = L.Ledger(gw.ledger.path, read_only=True)
    first, second = L.replay(ledger, task), L.replay(ledger, task)
    ledger.close()
    assert first == second and first["consistent"] and first["final_state"] == L.COMMITTED
    calls = [(e["tool_name"], e["ok"], e["error_code"]) for e in first["events"] if e["kind"] == "tool_call"]
    assert calls == [("patch_file", True, None), ("run_command", True, None), ("read_file", False, "PATH_ESCAPE")]
    plan = next(e for e in first["events"] if e["kind"] == "commit_plan")
    assert "return a + b" in plan["result"]["patch"]
