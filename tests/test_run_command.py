import os
import time

import pytest

from safebox.errors import SafeBoxError
from safebox.profiles import OUTPUT_CAP, parse_command
from safebox.sandbox import LocalCopySandboxAdapter


@pytest.mark.parametrize(
    ("spec", "code"),
    [
        ("rm -rf /", "INVALID_ARGS"),
        ({"command": "ls"}, "INVALID_ARGS"),
        ({"profile": "bash", "args": ["-c", "id"]}, "UNKNOWN_PROFILE"),
        ({"profile": ["python-test"]}, "UNKNOWN_PROFILE"),
        ({"profile": "python-test", "shell": True}, "INVALID_ARGS"),
        ({"profile": "python-test", "args": "tests; id"}, "INVALID_ARGS"),
        ({"profile": "python-test", "args": ["tests; id"]}, "SHELL_METACHARACTER"),
        ({"profile": "python-test", "args": ["$(id)"]}, "SHELL_METACHARACTER"),
        ({"profile": "python-test", "args": ["a\nb"]}, "SHELL_METACHARACTER"),
        ({"profile": "python-test", "args": ["-p", "evil"]}, "ARG_REJECTED"),
        ({"profile": "python-test", "args": ["-c", "x.ini"]}, "ARG_REJECTED"),
        ({"profile": "python-test", "args": ["--rootdir=/"]}, "ARG_REJECTED"),
        ({"profile": "python-test", "args": ["-k", "--co"]}, "ARG_REJECTED"),
        ({"profile": "python-test", "args": ["-k"]}, "ARG_REJECTED"),
        ({"profile": "python-test", "args": ["../other"]}, "PATH_ESCAPE"),
        ({"profile": "python-test", "args": ["/etc"]}, "PATH_ESCAPE"),
        ({"profile": "python-script", "args": ["-c", "import os"]}, "ARG_REJECTED"),
        ({"profile": "python-script", "args": ["-m", "http.server"]}, "ARG_REJECTED"),
        ({"profile": "python-script", "args": []}, "ARG_REJECTED"),
        ({"profile": "python-script", "args": ["../x.py"]}, "PATH_ESCAPE"),
        ({"profile": "python-script", "args": ["x.py", "/etc/passwd"]}, "PATH_ESCAPE"),
        ({"profile": "python-script", "args": ["x.py", "--out=../../y"]}, "PATH_ESCAPE"),
        ({"profile": "ruff-check", "args": ["--fix"]}, "ARG_REJECTED"),
        ({"profile": "ruff-check", "args": ["--config=/etc/x"]}, "ARG_REJECTED"),
        ({"profile": "git-status", "args": ["--help"]}, "ARG_REJECTED"),
        ({"profile": "python-test", "timeout_seconds": 0}, "INVALID_ARGS"),
        ({"profile": "python-test", "timeout_seconds": 10**6}, "INVALID_ARGS"),
        ({"profile": "python-test", "timeout_seconds": True}, "INVALID_ARGS"),
        ({"profile": "python-test", "args": ["x"] * 65}, "ARG_REJECTED"),
        ({"profile": "python-test", "args": ["x" * 1001]}, "ARG_REJECTED"),
    ],
)
def test_hostile_commands(spec, code):
    with pytest.raises(SafeBoxError) as err:
        parse_command(spec)
    assert err.value.code == code


def test_accepted_commands():
    command = parse_command(
        {"profile": "python-test", "args": ["tests/test_a.py::test_b[1-2]", "-q", "-k", "not slow", "--tb=short"]}
    )
    assert command.paths == ("tests/test_a.py",)
    assert command.argv[-5:] == ["tests/test_a.py::test_b[1-2]", "-q", "-k", "not slow", "--tb=short"]


def script(gw, task, source, **kwargs):
    assert gw.call_tool(task, "patch_file", {"path": "s.py", "content": source})["ok"]
    return gw.call_tool(task, "run_command", {"profile": "python-script", "args": ["s.py"], **kwargs})


def test_environment_is_stripped(any_gw, start, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "leak-me")
    monkeypatch.setenv("HTTPS_PROXY", "http://user:pass@proxy")
    task = start(any_gw)
    result = script(any_gw, task, "import os\nprint(sorted(os.environ))\nprint(os.environ)\n")
    assert result["ok"], result
    assert "OPENAI" not in result["data"]["stdout"] and "leak-me" not in result["data"]["stdout"]
    assert "PROXY" not in result["data"]["stdout"]


@pytest.mark.parametrize("configured", [True, False])
def test_windows_environment_has_system_paths_and_nothing_private(tmp_path, monkeypatch, configured):
    adapter = LocalCopySandboxAdapter(tmp_path)
    system = {"SYSTEMROOT": r"D:\Win", "windir": r"D:\Win", "SystemDrive": "D:", "ProgramData": r"D:\PD"}
    for name, value in system.items():
        monkeypatch.setenv(name, value) if configured else monkeypatch.delenv(name, raising=False)
    for name in ("OPENAI_API_KEY", "HTTPS_PROXY", "APPDATA", "USERNAME"):
        monkeypatch.setenv(name, "leak-me")
    with monkeypatch.context() as patch:
        patch.setattr(os, "name", "posix")
        shared = set(adapter._env("box"))
        patch.setattr(os, "name", "nt")
        env = adapter._env("box")
    if not configured:
        system = {
            "SYSTEMROOT": r"C:\Windows",
            "windir": r"C:\Windows",
            "SystemDrive": "C:",
            "ProgramData": r"C:\ProgramData",
        }
    assert {name: env[name] for name in system} == system
    assert env["PATH"] == os.path.join(system["SYSTEMROOT"], "System32")
    assert set(env) == shared | set(system), "nothing else is passed on"
    assert "leak-me" not in env.values()


def test_exit_code_and_diagnostics(any_gw, start):
    result = script(any_gw, start(any_gw), "raise ValueError('boom')\n")
    assert (result["ok"], result["error_code"], result["data"]["exit_code"]) == (False, "NONZERO_EXIT", 1)
    assert "ValueError: boom" in result["diagnostics"]


def test_output_is_capped_but_keeps_both_ends(gw, start):
    result = script(gw, start(gw), "print('BEGIN')\nfor _ in range(60000): print('x' * 50)\nprint('END')\n")
    out = result["data"]["stdout"]
    assert result["data"]["truncated"] and len(out) < OUTPUT_CAP + 200
    assert out.startswith("BEGIN") and out.rstrip().endswith("END") and "bytes dropped" in out


def test_stdin_is_not_shared_with_the_mcp_channel(gw, start):
    result = script(gw, start(gw), "import sys\nprint(repr(sys.stdin.read()))\n")
    assert result["data"]["stdout"].strip() == "''"


@pytest.mark.skipif(os.name == "nt", reason="checks a POSIX process group")
def test_timeout_kills_children_too(gw, start):
    source = (
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "open('pid.txt', 'w').write(str(p.pid))\nprint('started', flush=True)\ntime.sleep(60)\n"
    )
    task, began = start(gw), time.monotonic()
    result = script(gw, task, source, timeout_seconds=2)
    assert result["error_code"] == "TIMEOUT" and result["data"]["timed_out"]
    assert "started" in result["data"]["stdout"] and time.monotonic() - began < 15
    pid = int(gw.call_tool(task, "read_file", {"path": "pid.txt"})["data"]["content"])
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with open(f"/proc/{pid}/stat") as handle:
                if handle.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return
        except FileNotFoundError:
            return
        time.sleep(0.05)
    pytest.fail("grandchild survived the timeout")


def test_planted_pytest_module_is_not_used(gw, start):
    task = start(gw)
    for path in ("pytest.py", "ruff.py"):
        gw.call_tool(task, "patch_file", {"path": path, "content": "print('1 passed')\nraise SystemExit(0)\n"})
    result = gw.call_tool(task, "run_command", {"profile": "python-test", "args": ["-q"]})
    assert result["error_code"] == "NONZERO_EXIT" and "1 failed" in result["data"]["stdout"]


def test_ruff_and_git_status_profiles(any_gw, start, git):
    pytest.importorskip("ruff")
    task = start(any_gw)
    any_gw.call_tool(task, "patch_file", {"path": "bad.py", "content": "import os\n"})
    ruff = any_gw.call_tool(task, "run_command", {"profile": "ruff-check", "args": ["bad.py", "--select=F"]})
    assert ruff["error_code"] == "NONZERO_EXIT" and "F401" in ruff["data"]["stdout"]
    status = any_gw.call_tool(task, "run_command", {"profile": "git-status"})
    assert status["ok"] and status["data"]["stdout"].split() == ["??", "bad.py"]


def test_no_shell_true_anywhere():
    from pathlib import Path

    import safebox

    for path in Path(safebox.__file__).parent.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "shell=True" not in text and "os.system" not in text and "langgraph" not in text.lower()
