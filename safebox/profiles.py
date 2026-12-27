"""run_command profiles: a fixed program plus an allow-list for arguments. There is no shell."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .errors import SafeBoxError
from .policy import normalize_rel

MAX_ARGS = 64
MAX_ARG_CHARS = 1000
OUTPUT_CAP = 64 * 1024  # bytes, for stdout and stderr each

_META = re.compile(r"[;&|\x60$<>^%\"\x00-\x1f]")

# "python -m pytest" would let a pytest.py planted in the workspace replace pytest itself.
# Import the real one first, then restore the usual "current directory is importable" rule.
_PYTEST = "import sys; p = sys.path.pop(0); import pytest; sys.path.insert(0, p); sys.exit(pytest.main())"
_RUFF = "import sys, runpy; sys.path.pop(0); runpy.run_module('ruff', run_name='__main__', alter_sys=True)"


def _reject(message: str):
    raise SafeBoxError("ARG_REJECTED", message)


def _path(arg: str) -> str:
    if arg.startswith("-"):
        _reject(f"option {arg!r} is not on this profile's allow-list")
    return normalize_rel(arg, allow_root=True)


def _pytest_args(args: list[str]) -> list[str]:
    flag = re.compile(
        r"-q|-v|-vv|-x|-s|-l|-ra|-rA|--collect-only|--maxfail=\d{1,4}|--durations=\d{1,3}"
        r"|--tb=(auto|long|short|line|native|no)"
    )
    paths, i = [], 0
    while i < len(args):
        if args[i] in ("-k", "-m"):
            if i + 1 >= len(args) or not re.fullmatch(r"[\w ().,=\[\]][\w ().,=\[\]-]*", args[i + 1]):
                _reject(f"{args[i]} needs a plain expression")
            i += 2
            continue
        if not flag.fullmatch(args[i]):
            paths.append(_path(args[i].split("::", 1)[0]))
        i += 1
    return paths


def _script_args(args: list[str]) -> list[str]:
    if not args or not args[0].endswith(".py"):
        _reject("the first argument must be a .py file inside the workspace")
    for arg in args[1:]:
        value = arg.split("=", 1)[-1].replace("\\", "/")
        if value.startswith("/") or re.match(r"^[A-Za-z]:", value) or ".." in value.split("/"):
            raise SafeBoxError("PATH_ESCAPE", f"argument points outside the workspace: {arg!r}")
    return [_path(args[0])]


def _ruff_args(args: list[str]) -> list[str]:
    flag = re.compile(r"--(select|ignore|extend-select)=[A-Z0-9,]+|--output-format=(concise|full|json|github)")
    return [_path(a) for a in args if not flag.fullmatch(a)]


def _no_args(args: list[str]) -> list[str]:
    if args:
        _reject("this profile takes no arguments")
    return []


@dataclass(frozen=True)
class Profile:
    name: str
    summary: str
    program: str  # logical name; each adapter maps it to a fixed executable
    fixed: tuple[str, ...]
    check_args: Callable[[list[str]], list[str]]
    default_timeout: int = 60
    max_timeout: int = 300
    # As a verification check, exit code 0 alone is not enough: this must appear in stdout too.
    pass_pattern: str | None = None


PROFILES = {
    p.name: p
    for p in (
        Profile(
            "python-test",
            "pytest. Args: test paths/node ids, -q -v -x -s -k EXPR -m EXPR --tb=... --maxfail=N",
            "python",
            ("-c", _PYTEST, "-p", "no:cacheprovider"),
            _pytest_args,
            120,
            900,
            r"\b\d+ passed\b",
        ),
        Profile(
            "python-script",
            "Run a .py file from the workspace. Args: script path, then plain script arguments",
            "python",
            (),
            _script_args,
        ),
        Profile(
            "ruff-check",
            "ruff check, no auto-fix. Args: paths, --select=RULES --ignore=RULES --output-format=...",
            "python",
            ("-c", _RUFF, "check", "--no-cache"),
            _ruff_args,
        ),
        Profile(
            "git-status",
            "Changed files compared with the start of the task. No args",
            "git",
            ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "status", "--porcelain=v1"),
            _no_args,
        ),
    )
}


@dataclass(frozen=True)
class Command:
    profile: Profile
    args: tuple[str, ...]
    timeout: int
    paths: tuple[str, ...]  # workspace paths among the args; the adapter re-checks them for links

    @property
    def argv(self) -> list[str]:
        return [*self.profile.fixed, *self.args]


def parse_command(spec) -> Command:
    """Validate {"profile", "args", "timeout_seconds"}. Anything else, such as a raw string, is refused."""
    if not isinstance(spec, dict):
        raise SafeBoxError("INVALID_ARGS", "a command is an object with profile and args, never a shell string")
    if extra := set(spec) - {"profile", "args", "timeout_seconds"}:
        raise SafeBoxError("INVALID_ARGS", f"unknown fields: {sorted(extra)}")
    profile = PROFILES.get(spec["profile"]) if isinstance(spec.get("profile"), str) else None
    if profile is None:
        raise SafeBoxError("UNKNOWN_PROFILE", f"profile must be one of {sorted(PROFILES)}")
    args = spec.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise SafeBoxError("INVALID_ARGS", "args must be an array of strings")
    if len(args) > MAX_ARGS or any(not a or len(a) > MAX_ARG_CHARS for a in args):
        raise SafeBoxError("ARG_REJECTED", f"at most {MAX_ARGS} args of 1-{MAX_ARG_CHARS} characters")
    for arg in args:
        if _META.search(arg):
            raise SafeBoxError("SHELL_METACHARACTER", f"shell metacharacters are refused: {arg!r}; use a file for data")
    timeout = spec.get("timeout_seconds", profile.default_timeout)
    if type(timeout) is not int or not 1 <= timeout <= profile.max_timeout:
        raise SafeBoxError("INVALID_ARGS", f"timeout_seconds must be an integer from 1 to {profile.max_timeout}")
    return Command(profile, tuple(args), timeout, tuple(profile.check_args(args)))
