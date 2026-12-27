"""Run one process: no shell, no inherited stdin, bounded output, hard timeout, tree kill."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass


@dataclass
class ExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False
    truncated: bool = False


class _Tail:
    """Keeps the first and last half of a stream; test summaries sit at the end."""

    def __init__(self, cap: int):
        self.half = cap // 2
        self.head, self.tail, self.total = bytearray(), bytearray(), 0

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        room = self.half - len(self.head)
        self.head += chunk[:room]
        self.tail += chunk[room:]
        if len(self.tail) > self.half:
            del self.tail[: len(self.tail) - self.half]

    @property
    def truncated(self) -> bool:
        return self.total > len(self.head) + len(self.tail)

    def text(self) -> str:
        gap = b""
        if self.truncated:
            gap = b"\n...[%d bytes dropped]...\n" % (self.total - len(self.head) - len(self.tail))
        return bytes(self.head + gap + self.tail).decode("utf-8", "replace")


def kill_tree(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        if proc.poll() is None:  # /T walks parent links, which need the parent alive
            subprocess.run(
                [
                    os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe"),
                    "/T",
                    "/F",
                    "/PID",
                    str(proc.pid),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)  # also ends children left behind by a finished parent
        except (ProcessLookupError, PermissionError):
            pass
    if proc.poll() is None:
        proc.kill()


def run_process(argv, *, cwd=None, env=None, timeout: float, cap: int, stdin: bytes | None = None) -> ExecResult:
    started = time.monotonic()
    kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(
        argv,
        shell=False,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        # Never inherit stdin: in MCP mode it is the protocol channel.
        stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
        **kwargs,
    )
    sinks = (_Tail(cap), _Tail(cap))

    def drain(pipe, sink):
        while chunk := pipe.read1(65536):
            sink.feed(chunk)

    def feed():
        try:
            proc.stdin.write(stdin)
            proc.stdin.close()
        except OSError:
            pass

    threads = [
        threading.Thread(target=drain, args=a, daemon=True) for a in zip((proc.stdout, proc.stderr), sinks, strict=True)
    ]
    if stdin is not None:
        threads.append(threading.Thread(target=feed, daemon=True))
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        kill_tree(proc)
        proc.wait()
    for thread in threads:
        thread.join(2)  # bounded: a detached grandchild may still hold the pipe open
    return ExecResult(
        None if timed_out else proc.returncode,
        sinks[0].text(),
        sinks[1].text(),
        round((time.monotonic() - started) * 1000, 1),
        timed_out,
        sinks[0].truncated or sinks[1].truncated,
    )
