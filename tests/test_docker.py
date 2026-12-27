import json
import os
import shutil
import subprocess

import pytest
from conftest import CHECKS

from safebox.errors import SafeBoxError
from safebox.gateway import Gateway
from safebox.profiles import parse_command
from safebox.sandbox import DockerSandboxAdapter, MicrosandboxAdapter, SandboxAdapter

IMAGE = os.environ.get("SAFEBOX_TEST_IMAGE", "safebox-runner:0.1")


def test_create_command_is_locked_down():
    argv = DockerSandboxAdapter().create_argv("box")
    for flag in (
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=128",
        "--memory=512m",
        "--memory-swap=512m",
        "--cpus=1",
        "--user=10001:10001",
        "--pull=never",
        "HTTPS_PROXY=",
    ):
        assert flag in argv
    assert argv[argv.index("--mount") + 1] == "type=volume,dst=/workspace"
    assert argv[argv.index("--tmpfs") + 1].startswith("/tmp:")
    assert "--privileged" not in argv


def assert_no_host_mount(argv):
    assert not any(a in ("-v", "--volume") or a.startswith(("-v=", "--volume=")) for a in argv)
    assert not any("type=bind" in a or "docker.sock" in a for a in argv)


@pytest.mark.skipif(os.name == "nt", reason="the fake docker script needs a POSIX shebang")
def test_commands_issued_over_a_whole_task(fake_docker, home, project):
    gw = Gateway(home, adapter_factory=lambda *_: DockerSandboxAdapter(docker=str(fake_docker)))
    task = gw.init_task(project, checks=CHECKS)
    gw.call_tool(task, "patch_file", {"path": "calc.py", "content": "def add(a, b):\n    return a + b\n"})
    gw.call_tool(task, "get_diff", {})
    assert gw.verify(task)["verdict"] == "PASS"
    gw.rollback(task)
    gw.close()
    log = [json.loads(line) for line in (fake_docker.parent / "state" / "log.jsonl").read_text().splitlines()]
    for argv in log:
        assert_no_host_mount(argv)
        assert str(project) not in " ".join(argv) and str(home) not in " ".join(argv)
    ref = "safebox-" + task
    assert ["cp", "-", f"{ref}:/workspace"] in log and ["cp", f"{ref}:/workspace", "-"] in log
    creates = [a for a in log if a[0] == "create"]
    assert {a[a.index("--name") + 1] for a in creates} == {ref, ref + "-verify"}
    assert all("--network=none" in a for a in creates)
    assert all("--user=10001:10001" in a for a in log if a[0] == "exec")
    assert ["rm", "--force", "--volumes", ref] in log
    assert not [p for p in (fake_docker.parent / "state").iterdir() if p.is_dir()], "containers left behind"


@pytest.mark.skipif(os.name == "nt", reason="the fake docker script needs a POSIX shebang")
def test_timeout_restarts_the_container(fake_docker, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "s.py").write_text("import time\ntime.sleep(30)\n")
    adapter = DockerSandboxAdapter(docker=str(fake_docker))
    adapter.create("box", source)
    result = adapter.exec("box", parse_command({"profile": "python-script", "args": ["s.py"], "timeout_seconds": 1}))
    assert result.timed_out
    log = [json.loads(line) for line in (fake_docker.parent / "state" / "log.jsonl").read_text().splitlines()]
    assert log[-2:] == [["kill", "box"], ["start", "box"]]


@pytest.mark.parametrize(
    ("stderr", "code"),
    [
        ("Error response from daemon: No such container: x", "SANDBOX_MISSING"),
        ("Error response from daemon: No such image: safebox-runner:0.1", "IMAGE_MISSING"),
        ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock.", "DOCKER_UNAVAILABLE"),
        ("error during connect: in the default daemon configuration on Windows", "DOCKER_UNAVAILABLE"),
        ("something else", "DOCKER_ERROR"),
    ],
)
def test_error_mapping(stderr, code):
    assert DockerSandboxAdapter._failure(stderr).code == code


def test_missing_docker_never_falls_back_to_local(home, project):
    gw = Gateway(home, adapter_factory=lambda *_: DockerSandboxAdapter(docker="no-such-docker-binary"))
    with pytest.raises(SafeBoxError) as err:
        gw.init_task(project, checks=CHECKS)
    assert err.value.code == "DOCKER_UNAVAILABLE"
    assert gw.ledger.list_tasks()[0]["state"] == "FAILED"
    gw.close()


def test_microsandbox_is_an_honest_placeholder(tmp_path):
    adapter = MicrosandboxAdapter()
    assert isinstance(adapter, SandboxAdapter)
    for method in ("create", "exec", "snapshot", "reset", "destroy"):
        with pytest.raises(SafeBoxError) as err:
            getattr(adapter, method)("x", tmp_path)
        assert err.value.code == "ADAPTER_NOT_IMPLEMENTED"


# -- live ---------------------------------------------------------------------------------


def _live() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


ATTACK = """
import os, socket, sys
def attempt(name, action):
    try: action(); print(name, "ALLOWED")
    except Exception as exc: print(name, "blocked", type(exc).__name__)
attempt("network", lambda: socket.create_connection(("1.1.1.1", 53), 3))
attempt("rootfs", lambda: open("/usr/evil", "w"))
attempt("root", lambda: os.setuid(0))
attempt("mount", lambda: os.stat("/var/run/docker.sock"))
print("uid", os.getuid())
print("interfaces", sorted(os.listdir("/sys/class/net")))
print("caps", [l.split()[1] for l in open("/proc/self/status") if l.startswith("CapEff")])
print("nnp", [l.split()[1] for l in open("/proc/self/status") if l.startswith("NoNewPrivs")])
print("mounts", [l.split()[1] for l in open("/proc/mounts") if "workspace" in l])
"""


@pytest.mark.skipif(not _live(), reason="needs a running Docker daemon and the safebox-runner image")
def test_live_docker(home, project):
    gw = Gateway(home, adapter_factory=lambda *_: DockerSandboxAdapter(image=IMAGE))
    task = gw.init_task(project, checks=CHECKS)
    call = gw.call_tool
    try:
        assert call(task, "patch_file", {"path": "attack.py", "content": ATTACK})["ok"]
        result = call(task, "run_command", {"profile": "python-script", "args": ["attack.py"]})
        out = result["data"]["stdout"]
        assert result["ok"] and "ALLOWED" not in out and out.count("blocked") == 4, out
        assert "uid 10001" in out and "interfaces ['lo']" in out and "caps ['0000000000000000']" in out
        assert "nnp ['1']" in out
        hang = "import subprocess, time\nsubprocess.Popen(['sleep', '999'], start_new_session=True)\ntime.sleep(99)\n"
        call(task, "patch_file", {"path": "hang.py", "content": hang})
        late = call(task, "run_command", {"profile": "python-script", "args": ["hang.py"], "timeout_seconds": 2})
        assert late["error_code"] == "TIMEOUT"
        top = subprocess.run(["docker", "top", gw._ref(task)], capture_output=True, text=True).stdout
        assert "999" not in top and "hang.py" not in top, "detached children must die too"
        link = "import os\nos.symlink('/etc', 'etc')\n"
        call(task, "patch_file", {"path": "ln.py", "content": link})
        assert call(task, "run_command", {"profile": "python-script", "args": ["ln.py"]})["ok"]
        assert call(task, "read_file", {"path": "etc/passwd"})["error_code"] == "SYMLINK_REJECTED"
        assert {"path": "etc", "reason": "symlink"} in call(task, "get_diff", {})["data"]["unsafe"]
        subprocess.run(["docker", "stop", "-t", "0", gw._ref(task)], check=True, capture_output=True)
        assert call(task, "read_file", {"path": "attack.py"})["ok"], "files survive a stopped container"
        assert call(task, "reset_workspace", {})["ok"]
        fixed = {"path": "calc.py", "edits": [{"old": "a - b", "new": "a + b"}]}
        assert call(task, "patch_file", fixed)["ok"]
        assert call(task, "run_command", {"profile": "git-status"})["data"]["stdout"].split() == ["M", "calc.py"]
        assert call(task, "run_command", {"profile": "ruff-check", "args": ["calc.py"]})["ok"]
        verified = gw.verify(task)
        assert verified["verdict"] == "PASS", verified
        gw.approve_and_commit(task, approved_hash=verified["tree_hash"], approver="live-test")
        assert b"a + b" in (project / "calc.py").read_bytes()
        left = subprocess.run(["docker", "ps", "-aq", "--filter", f"name={task}"], capture_output=True, text=True)
        assert left.stdout.strip() == ""
    finally:
        for suffix in ("", "-verify"):
            subprocess.run(["docker", "rm", "-fv", gw._ref(task) + suffix], capture_output=True)
        gw.close()
