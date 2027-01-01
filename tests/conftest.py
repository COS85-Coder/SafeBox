import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from safebox.gateway import Gateway
from safebox.sandbox import DockerSandboxAdapter, make_adapter

CHECKS = [{"profile": "python-test", "args": ["-q"]}]


@pytest.fixture
def project(tmp_path):
    """A small project with a bug, a secret and some clutter."""
    root = tmp_path / "project"
    (root / "tests").mkdir(parents=True)
    (root / "calc.py").write_bytes(b"def add(a, b):\n    return a - b\n")
    (root / "old.txt").write_bytes(b"remove me\n")
    (root / "logo.bin").write_bytes(b"\x00\x01\x02")
    (root / "tests" / "test_calc.py").write_bytes(
        b"from calc import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n"
    )
    (root / ".gitignore").write_bytes(b"*.log\nbuild/\n")
    (root / ".env").write_bytes(b"TOKEN=top\n")
    (root / "debug.log").write_bytes(b"noise\n")
    return root


@pytest.fixture
def fake_docker(tmp_path):
    folder = tmp_path / "fakedocker"
    folder.mkdir()
    script = folder / "docker"
    source = (Path(__file__).parent / "fake_docker.py").read_text()
    script.write_text(source.replace("#!/usr/bin/env python3", "#!" + sys.executable, 1))
    script.chmod(0o755)
    return script


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def gw(home):
    gateway = Gateway(home)
    yield gateway
    gateway.close()


@pytest.fixture(params=["local", "docker"])
def any_gw(request, home):
    """The same scenario on both adapters; docker is the fake CLI here."""
    if request.param == "docker":
        if os.name == "nt":
            pytest.skip("the fake docker script needs a POSIX shebang")
        script = request.getfixturevalue("fake_docker")
        gateway = Gateway(home, adapter_factory=lambda *_: DockerSandboxAdapter(docker=str(script)))
    else:
        gateway = Gateway(home, adapter_factory=lambda name, home, image: make_adapter("local", home))
    yield gateway
    gateway.close()


@pytest.fixture
def start(project):
    def _start(gateway, **kwargs):
        kwargs.setdefault("checks", CHECKS)
        kwargs.setdefault("adapter", "local")
        return gateway.init_task(project, **kwargs)

    return _start


@pytest.fixture
def git():
    if not shutil.which("git"):
        pytest.skip("git is not installed")

    def _git(cwd, *args, **kwargs):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        base = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false"]
        return subprocess.run([*base, *args], cwd=cwd, env=env, capture_output=True, **kwargs)

    return _git


def fix_bug(gateway, task):
    result = gateway.call_tool(
        task, "patch_file", {"path": "calc.py", "edits": [{"old": "return a - b", "new": "return a + b"}]}
    )
    assert result["ok"], result


def link_dir(link, target):
    """A directory link: a junction on Windows (no special rights needed), a symlink elsewhere."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def symlink(link, target, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except OSError:
        pytest.skip("creating symlinks is not permitted here (Windows needs developer mode)")


# -- local bridge: linux-target commands need bash on Windows ------------------

requires_bash = pytest.mark.skipif(
    os.name == "nt" and shutil.which("bash") is None,
    reason="Windows without bash cannot execute linux-target commands (elsewhere /bin/sh is used)",
)


@pytest.fixture
def pretend_bash(monkeypatch):
    """Make the bridge believe bash exists, for tests that only submit linux commands and never run them.

    Only affects this process: a bridge started as a subprocess still sees the real PATH.
    """
    import safebox.mcp_bridge as mcp_bridge

    real_which = shutil.which

    def fake_which(cmd, *args, **kwargs):
        if cmd == "bash":
            return "/fake/bin/bash"
        return real_which(cmd, *args, **kwargs)

    monkeypatch.setattr(mcp_bridge.shutil, "which", fake_which)


@pytest.fixture
def bash_on_child_path(tmp_path, monkeypatch):
    """Put a placeholder 'bash' on PATH so bridge subprocesses see bash as installed.

    Only for subprocess tests that submit linux commands without executing them.
    """
    bindir = tmp_path / "fake-bash-bin"
    bindir.mkdir()
    for name in ("bash", "bash.exe"):
        stub = bindir / name
        stub.write_text("")
        stub.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
