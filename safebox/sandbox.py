"""Sandbox adapters. SandboxAdapter is the only thing the rest of SafeBox knows about isolation.

DockerSandboxAdapter     kernel-namespace isolation, no network, no host mounts.
LocalCopySandboxAdapter  a copied folder only. NOT a security boundary against hostile code.
MicrosandboxAdapter      placeholder for a later hardware-VM comparison.
"""

from __future__ import annotations

import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from pathlib import Path

from .errors import SafeBoxError
from .policy import is_pruned, is_redirect, normalize_rel, resolve_in_root
from .proc import ExecResult, run_process
from .profiles import OUTPUT_CAP, Command
from .workspace import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, entry_for, read_bytes, write_new

_BASE_ENV = {
    "LANG": "C.UTF-8",
    "PYTHONUTF8": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONNOUSERSITE": "1",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
}


class SandboxAdapter(ABC):
    """Five lifecycle methods plus file helpers. A sandbox is addressed by its name (the "ref")."""

    name = "abstract"

    # -- lifecycle ---------------------------------------------------------

    @abstractmethod
    def create(self, ref: str, source: Path) -> None:
        """Create a sandbox holding a copy of source, replacing a leftover one of the same name."""

    @abstractmethod
    def exec(self, ref: str, command: Command) -> ExecResult:
        """Run one validated profile command in the workspace root."""

    def snapshot(self, ref: str, dest: Path | None = None, select: Callable[[str], bool] | None = None) -> dict:
        """Hash every file. With dest, also write the selected files there.

        Returns {"files": manifest, "unsafe": [{"path", "reason"}]}. Links and special files are
        reported as unsafe and never followed.
        """
        files: dict[str, dict] = {}
        unsafe: list[dict] = []
        folded: dict[str, str] = {}
        total = 0
        for rel, problem, executable, load in self._entries(ref):
            if is_pruned(rel):
                continue
            if problem is None:
                try:
                    problem = None if normalize_rel(rel) == rel else "unsafe_name"
                except SafeBoxError:
                    problem = "unsafe_name"
            if problem is None and folded.setdefault(rel.casefold(), rel) != rel:
                problem = "case_collision"
            data = b""
            if problem is None:
                try:
                    data = load()
                except (OSError, SafeBoxError) as exc:
                    problem = getattr(exc, "code", type(exc).__name__).lower()
            if problem is not None:
                unsafe.append({"path": rel.encode("utf-8", "replace").decode(), "reason": problem})
                continue
            total += len(data)
            if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                raise SafeBoxError("SANDBOX_TOO_LARGE", "the sandbox holds too many files or bytes to export")
            files[rel] = entry_for(data, executable)
            if dest is not None and (select is None or select(rel)):
                write_new(dest, rel, data, files[rel]["exec"])
        return {"files": files, "unsafe": unsafe}

    @abstractmethod
    def reset(self, ref: str, source: Path) -> None:
        """Throw everything away, running processes included, and start again from source."""

    @abstractmethod
    def destroy(self, ref: str) -> None:
        """Remove the sandbox. Must succeed if it is already gone."""

    def wake(self, ref: str) -> None:  # noqa: B027
        """Called before each operation. After a reboot a container is stopped but its files are intact."""

    # -- file helpers ------------------------------------------------------

    @abstractmethod
    def _entries(self, ref: str) -> Iterator[tuple[str, str | None, bool, Callable[[], bytes]]]:
        """Yield (rel, problem, executable, load) for every non-directory entry."""

    @abstractmethod
    def check_path(self, ref: str, rel: str) -> None:
        """Raise if any existing component of rel is a link."""

    @abstractmethod
    def read_file(self, ref: str, rel: str) -> bytes: ...

    @abstractmethod
    def write_file(self, ref: str, rel: str, data: bytes) -> None: ...

    @abstractmethod
    def delete_file(self, ref: str, rel: str) -> None: ...


# -- local copy ----------------------------------------------------------------


def _force_remove(func, path, _exc) -> None:
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)  # Windows refuses to delete read-only files
    func(path)


def remove_tree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, onerror=_force_remove)


class LocalCopySandboxAdapter(SandboxAdapter):
    """A disposable folder copy. Works without Docker, on Windows too.

    It protects the original folder from mistakes. It does NOT stop hostile code: a script runs as
    you, with network access, and can open any file you can. Use Docker for untrusted work.
    """

    name = "local"

    def __init__(self, home: Path):
        self.root = Path(home) / "sandboxes"

    def _workspace(self, ref: str) -> Path:
        path = self.root / ref / "workspace"
        if not path.is_dir():
            raise SafeBoxError("SANDBOX_MISSING", "the sandbox no longer exists; use reset_workspace to rebuild it")
        return path

    def create(self, ref: str, source: Path) -> None:
        self.destroy(ref)
        (self.root / ref / "tmp").mkdir(parents=True)
        shutil.copytree(source, self.root / ref / "workspace", symlinks=True)
        self._git_baseline(ref)

    def _git_baseline(self, ref: str) -> None:
        """A throwaway repository, so that git-status has something to compare with. Best effort."""
        git = shutil.which("git")
        if not git:
            return
        base = [git, "-c", "user.name=safebox", "-c", "user.email=safebox@localhost", "-c", "core.autocrlf=false"]
        for args in (["init", "-q"], ["add", "-A", "-f"], ["commit", "-q", "--allow-empty", "-m", "baseline"]):
            result = run_process([*base, *args], cwd=self._workspace(ref), env=self._env(ref), timeout=60, cap=4096)
            if result.exit_code != 0:
                return

    def _env(self, ref: str) -> dict[str, str]:
        """Built from nothing: no token, proxy or PATH entry of yours is passed on."""
        tmp = str(self.root / ref / "tmp")
        env = dict(_BASE_ENV)
        env.update(HOME=tmp, USERPROFILE=tmp, TMPDIR=tmp, TEMP=tmp, TMP=tmp)
        env["GIT_CEILING_DIRECTORIES"] = str(self.root / ref)
        if os.name == "nt":
            windows = os.environ.get("SYSTEMROOT") or r"C:\Windows"
            env.update(SYSTEMROOT=windows, PATH=os.path.join(windows, "System32"))
            # Fixed system locations, not secrets. Without them Windows creates a folder literally
            # named %SystemDrive% in the workspace, which then shows up as an agent change.
            env["windir"] = os.environ.get("windir") or windows
            env["SystemDrive"] = os.environ.get("SystemDrive") or "C:"
            env["ProgramData"] = os.environ.get("ProgramData") or r"C:\ProgramData"
        else:
            env["PATH"] = "/usr/bin:/bin"
        return env

    def exec(self, ref: str, command: Command) -> ExecResult:
        workspace = self._workspace(ref)
        for rel in command.paths:
            resolve_in_root(workspace, rel)
        program = sys.executable if command.profile.program == "python" else shutil.which(command.profile.program)
        if not program:
            raise SafeBoxError("EXECUTABLE_MISSING", f"{command.profile.program} is not installed")
        return run_process(
            [program, *command.argv], cwd=workspace, env=self._env(ref), timeout=command.timeout, cap=OUTPUT_CAP
        )

    def reset(self, ref: str, source: Path) -> None:
        self.create(ref, source)

    def destroy(self, ref: str) -> None:
        remove_tree(self.root / ref)

    def _entries(self, ref: str):
        root = self._workspace(ref)

        def walk(directory: Path, prefix: str):
            for name in sorted(os.listdir(directory)):
                rel, path = prefix + name, directory / name
                if is_pruned(rel):
                    continue
                st = os.lstat(path)
                if is_redirect(st):
                    yield rel, "symlink", False, bytes
                elif stat.S_ISDIR(st.st_mode):
                    yield from walk(path, rel + "/")
                elif not stat.S_ISREG(st.st_mode):
                    yield rel, "special_file", False, bytes
                elif st.st_nlink > 1:
                    yield rel, "hard_link", False, bytes
                else:
                    yield rel, None, bool(st.st_mode & 0o100), lambda p=path: read_bytes(p)[0]

        yield from walk(root, "")

    def check_path(self, ref: str, rel: str) -> None:
        resolve_in_root(self._workspace(ref), rel)

    def _file(self, ref: str, rel: str) -> Path:
        path = resolve_in_root(self._workspace(ref), rel)
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            raise SafeBoxError("NOT_FOUND", f"{rel!r} does not exist") from None
        if not stat.S_ISREG(st.st_mode):
            raise SafeBoxError("NOT_A_FILE", f"{rel!r} is not a regular file")
        if st.st_nlink > 1:
            raise SafeBoxError("SYMLINK_REJECTED", f"{rel!r} is a hard link")
        return path

    def read_file(self, ref: str, rel: str) -> bytes:
        return read_bytes(self._file(ref, rel))[0]

    def write_file(self, ref: str, rel: str, data: bytes) -> None:
        mode = None
        try:
            existing = self._file(ref, rel)
            mode = stat.S_IMODE(existing.stat().st_mode)
            existing.unlink()
        except SafeBoxError as exc:
            if exc.code != "NOT_FOUND":
                raise
        write_new(self._workspace(ref), rel, data, bool(mode and mode & 0o100))

    def delete_file(self, ref: str, rel: str) -> None:
        self._file(ref, rel).unlink()


# -- docker --------------------------------------------------------------------

# Runs INSIDE the container. Opens every component with O_NOFOLLOW, so links are refused race-free.
_FILE_HELPER = r"""
import os, stat, sys
op, rel, root, limit = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
def die(code):
    sys.stderr.write("SAFEBOX:" + code); sys.exit(41)
fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
parts = [p for p in rel.split("/") if p]
def look(name):
    try: st = os.lstat(name, dir_fd=fd)
    except FileNotFoundError: return None
    if stat.S_ISLNK(st.st_mode): die("SYMLINK_REJECTED")
    return st
for part in parts[:-1]:
    st = look(part)
    if st is None:
        if op == "check": sys.exit(0)
        if op != "write": die("NOT_FOUND")
        os.mkdir(part, dir_fd=fd)
    elif not stat.S_ISDIR(st.st_mode): die("PATH_INVALID")
    try: fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    except OSError: die("SYMLINK_REJECTED")
if not parts: sys.exit(0)
name, st = parts[-1], look(parts[-1])
if op == "check": sys.exit(0)
if st is None and op != "write": die("NOT_FOUND")
if st is not None and not stat.S_ISREG(st.st_mode): die("NOT_A_FILE")
if st is not None and st.st_nlink > 1: die("SYMLINK_REJECTED")
if op == "read":
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit: die("FILE_TOO_LARGE")
    sys.stdout.buffer.write(data)
elif op == "delete": os.unlink(name, dir_fd=fd)
elif op == "write":
    data = sys.stdin.buffer.read()
    mode = 0o755 if st is not None and st.st_mode & 0o100 else 0o644
    if st is not None: os.unlink(name, dir_fd=fd)
    with os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode, dir_fd=fd), "wb") as f: f.write(data)
"""


class DockerSandboxAdapter(SandboxAdapter):
    """One long-lived, locked-down container per sandbox. Files travel by docker cp, never by a host mount.

    /workspace is an anonymous Docker volume: docker cp refuses to write into a --read-only root
    filesystem, and cannot see a tmpfs. The volume lives inside Docker and is removed with the container.
    """

    name = "docker"
    USER = "10001:10001"

    def __init__(
        self,
        image: str = "safebox-runner:0.1",
        docker: str = "docker",
        memory: str = "512m",
        cpus: str = "1",
        pids: int = 128,
    ):
        self.image, self.docker = image, docker
        self.memory, self.cpus, self.pids = memory, cpus, pids

    # -- command lines (pure, so tests can assert on them) -------------------

    def create_argv(self, ref: str) -> list[str]:
        argv = [
            self.docker,
            "create",
            "--name",
            ref,
            "--label",
            "safebox=1",
            "--pull=never",
            "--init",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--pids-limit={self.pids}",
            f"--memory={self.memory}",
            f"--memory-swap={self.memory}",
            f"--cpus={self.cpus}",
            f"--user={self.USER}",
            "--log-driver=none",
            "--mount",
            "type=volume,dst=/workspace",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--workdir=/workspace",
        ]
        # The Docker CLI copies proxy settings, credentials included, from its config into containers.
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY"):
            argv += ["-e", f"{name}=", "-e", f"{name.lower()}="]
        return argv + ["--entrypoint=sleep", self.image, "infinity"]

    def exec_argv(self, ref: str, argv: list[str], env: dict | None = None, stdin: bool = False) -> list[str]:
        out = [self.docker, "exec", f"--user={self.USER}", "--workdir=/workspace"]
        if stdin:
            out.append("-i")
        for key, value in (env or {}).items():
            out += ["-e", f"{key}={value}"]
        return [*out, ref, *argv]

    # -- plumbing ------------------------------------------------------------

    def _run(self, argv, *, timeout=60, cap=64 * 1024, stdin=None, check=True) -> ExecResult:
        try:
            result = run_process(argv, timeout=timeout, cap=cap, stdin=stdin)
        except FileNotFoundError:
            raise SafeBoxError("DOCKER_UNAVAILABLE", "the docker command was not found") from None
        if check and result.exit_code != 0:
            raise self._failure(result.stderr or "docker timed out")
        return result

    @staticmethod
    def _failure(stderr: str) -> SafeBoxError:
        low = stderr.lower()
        if "no such container" in low:
            return SafeBoxError("SANDBOX_MISSING", "the container no longer exists; use reset_workspace to rebuild it")
        if "no such image" in low:
            return SafeBoxError("IMAGE_MISSING", "build it first: docker build -t safebox-runner:0.1 docker")
        if "cannot connect" in low or "error during connect" in low or "failed to connect" in low:
            return SafeBoxError("DOCKER_UNAVAILABLE", "the Docker daemon is not running")
        return SafeBoxError("DOCKER_ERROR", stderr.strip()[-500:])

    # -- lifecycle -------------------------------------------------------------

    def create(self, ref: str, source: Path) -> None:
        self.destroy(ref)
        try:
            self._run(self.create_argv(ref))
            self._run([self.docker, "start", ref])
            with tempfile.TemporaryFile() as archive:
                self._pack(source, archive)
                archive.seek(0)
                done = subprocess.run(
                    [self.docker, "cp", "-", f"{ref}:/workspace"],
                    stdin=archive,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=300,
                    check=False,
                )
            if done.returncode != 0:
                raise self._failure(done.stderr.decode("utf-8", "replace"))
            self._git_baseline(ref)
        except BaseException:
            self.destroy(ref)
            raise

    def _pack(self, source: Path, archive) -> None:
        """Tar with fixed owner and modes, so nothing about the host account leaks in."""
        uid, gid = map(int, self.USER.split(":"))
        with tarfile.open(fileobj=archive, mode="w", format=tarfile.PAX_FORMAT) as tar:

            def add(name: str, mode: int, data: bytes | None) -> None:
                info = tarfile.TarInfo(name)
                info.uid, info.gid, info.mode = uid, gid, mode
                info.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
                info.size = len(data or b"")
                tar.addfile(info, None if data is None else io.BytesIO(data))

            add(".", 0o777, None)
            for directory, dirs, names in os.walk(source):
                dirs.sort()
                base = Path(directory).relative_to(source)
                for name in dirs:
                    add((base / name).as_posix(), 0o777, None)
                for name in sorted(names):
                    data, st = read_bytes(Path(directory) / name)
                    add((base / name).as_posix(), 0o777 if st.st_mode & 0o100 else 0o666, data)

    def _git_baseline(self, ref: str) -> None:
        git = ["git", "-c", "user.name=safebox", "-c", "user.email=safebox@localhost"]
        for args in (["init", "-q"], ["add", "-A", "-f"], ["commit", "-q", "--allow-empty", "-m", "baseline"]):
            if self._run(self.exec_argv(ref, [*git, *args], self._env()), check=False).exit_code != 0:
                return  # image without git: only the git-status profile is affected

    @staticmethod
    def _env() -> dict[str, str]:
        return {**_BASE_ENV, "HOME": "/tmp"}

    def _restart(self, ref: str) -> None:
        """Killing the docker client leaves the process running, so the whole container is killed."""
        self._run([self.docker, "kill", ref], check=False)
        self._run([self.docker, "start", ref])

    def exec(self, ref: str, command: Command) -> ExecResult:
        for rel in command.paths:
            self.check_path(ref, rel)
        result = self._run(
            self.exec_argv(ref, [command.profile.program, *command.argv], self._env()),
            timeout=command.timeout,
            cap=OUTPUT_CAP,
            check=False,
        )
        if result.timed_out:
            self._restart(ref)
        elif result.exit_code in (1, 125) and result.stderr.startswith("Error response from daemon"):
            raise self._failure(result.stderr)
        elif result.exit_code in (126, 127) and "exec failed" in result.stderr + result.stdout:
            raise SafeBoxError("EXECUTABLE_MISSING", f"{command.profile.program} is not in image {self.image}")
        return result

    def reset(self, ref: str, source: Path) -> None:
        self.create(ref, source)

    def destroy(self, ref: str) -> None:
        result = self._run([self.docker, "rm", "--force", "--volumes", ref], check=False)
        if result.exit_code != 0 and "no such container" not in result.stderr.lower():
            raise self._failure(result.stderr or "docker rm timed out")

    # -- file helpers ------------------------------------------------------------

    def _entries(self, ref: str):
        """Stream docker cp output. The archive comes from the sandbox, so it is parsed, never extracted."""
        with tempfile.TemporaryFile() as archive, tempfile.TemporaryFile() as errors:
            proc = subprocess.Popen(
                [self.docker, "cp", f"{ref}:/workspace", "-"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=errors,
            )
            size, limit = 0, MAX_TOTAL_BYTES * 2
            try:
                while chunk := proc.stdout.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise SafeBoxError("SANDBOX_TOO_LARGE", "the sandbox holds too much data to export")
                    archive.write(chunk)
            finally:
                if size > limit:
                    proc.kill()
                proc.stdout.close()
                proc.wait()
            if proc.returncode != 0:
                errors.seek(0)
                raise self._failure(errors.read().decode("utf-8", "replace"))
            archive.seek(0)
            with tarfile.open(fileobj=archive, mode="r:") as tar:
                for member in tar:
                    rel = member.name.split("/", 1)[1] if "/" in member.name else ""
                    if not rel or member.isdir():
                        continue
                    if member.issym():
                        problem = "symlink"
                    elif member.islnk():
                        problem = "hard_link"
                    elif not member.isreg():
                        problem = "special_file"
                    elif member.size > MAX_FILE_BYTES:
                        problem = "file_too_large"
                    else:
                        problem = None
                    yield rel, problem, bool(member.mode & 0o100), lambda m=member: tar.extractfile(m).read()

    def _helper(self, ref: str, op: str, rel: str, stdin: bytes | None = None) -> bytes:
        """File access through a small script in the container; bytes in and out over pipes."""
        argv = self.exec_argv(
            ref,
            ["python", "-I", "-c", _FILE_HELPER, op, rel, "/workspace", str(MAX_FILE_BYTES)],
            stdin=stdin is not None,
        )
        try:
            done = subprocess.run(
                argv,
                input=stdin,
                stdin=subprocess.DEVNULL if stdin is None else None,
                capture_output=True,
                timeout=60,
                check=False,
            )
        except FileNotFoundError:
            raise SafeBoxError("DOCKER_UNAVAILABLE", "the docker command was not found") from None
        except subprocess.TimeoutExpired:
            raise SafeBoxError("DOCKER_ERROR", "file access timed out") from None
        if done.returncode:
            stderr = done.stderr.decode("utf-8", "replace")
            if done.returncode == 41 and "SAFEBOX:" in stderr:
                raise SafeBoxError(stderr.rsplit("SAFEBOX:", 1)[1].strip(), f"cannot {op} {rel!r}")
            raise self._failure(stderr)
        return done.stdout

    def check_path(self, ref: str, rel: str) -> None:
        self._helper(ref, "check", rel)

    def read_file(self, ref: str, rel: str) -> bytes:
        return self._helper(ref, "read", rel)

    def write_file(self, ref: str, rel: str, data: bytes) -> None:
        self._helper(ref, "write", rel, data)

    def delete_file(self, ref: str, rel: str) -> None:
        self._helper(ref, "delete", rel)

    def wake(self, ref: str) -> None:
        self._run([self.docker, "start", ref])


# -- microsandbox ----------------------------------------------------------------


class MicrosandboxAdapter(SandboxAdapter):
    """Placeholder, not implemented: every call fails with ADAPTER_NOT_IMPLEMENTED.

    Contract for a real version (Windows needs WHP, which upstream labels as preview):
      * pin one exact microsandbox version and refuse to start on any other;
      * boot with networking off, and copy files in and out without a shared host folder;
      * on timeout stop the VM rather than only the client process;
      * reset means a new VM from source, never an in-place clean-up;
      * pass the same adapter test suite as DockerSandboxAdapter before it can be selected.
    """

    name = "microsandbox"
    PINNED_VERSION: str | None = None

    def _todo(self, *_args, **_kwargs):
        raise SafeBoxError("ADAPTER_NOT_IMPLEMENTED", "microsandbox support is only a placeholder in v0.1")

    create = exec = snapshot = reset = destroy = wake = _todo
    _entries = check_path = read_file = write_file = delete_file = _todo


def make_adapter(name: str, home: Path, image: str | None = None) -> SandboxAdapter:
    if name == "docker":
        return DockerSandboxAdapter(image or "safebox-runner:0.1")
    if name == "local":
        return LocalCopySandboxAdapter(home)
    if name == "microsandbox":
        return MicrosandboxAdapter()
    raise SafeBoxError("INVALID_ARGS", f"unknown adapter {name!r}")
