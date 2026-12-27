"""Path safety and the copy-in filter. Pure decisions: nothing here writes to disk."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from pathlib import Path

from .errors import SafeBoxError

# Matched case-insensitively against EVERY path component. A .gitignore "!rule" cannot lift these.
SECRET_PATTERNS = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.ppk",
    "*secret*",
    "*credential*",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".ssh",
    ".aws",
    ".azure",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    ".git-credentials",
)
# .git goes as a whole: .git/config can hold tokens, and written-back hooks would run on the host.
VCS_NAMES = frozenset({".git", ".hg", ".svn"})
NOISE_PATTERNS = (
    "__pycache__",
    "*.pyc",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "node_modules",
    ".safebox-*.tmp",
)
# High-confidence token shapes only, so that ordinary source files are not dropped.
SECRET_CONTENT = re.compile(
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}"
    rb"|\bgithub_pat_[A-Za-z0-9_]{50}|\bsk-[A-Za-z0-9_-]{32}|\bxox[baprs]-[A-Za-z0-9-]{20}"
)
# Changes here deserve a second look: they can steer the checks or run on the host later.
SENSITIVE_PATTERNS = (
    "conftest.py",
    "test_*.py",
    "*_test.py",
    "pytest.ini",
    "tox.ini",
    "setup.cfg",
    "setup.py",
    "pyproject.toml",
    "package.json",
    "makefile",
    "dockerfile",
    "docker-compose*",
    "*.bat",
    "*.cmd",
    "*.ps1",
    "*.sh",
    ".github",
    ".vscode",
    ".idea",
    ".gitattributes",
    ".pre-commit-config.yaml",
    "sitecustomize.py",
    "*.pth",
)

_WINDOWS_RESERVED = re.compile(r"^(con|prn|aux|nul|conin\$|conout\$|com[0-9]|lpt[0-9])(\..*)?$", re.I)
_REPARSE_ATTRIBUTE = 0x400
_NAME_SURROGATE = 0x20000000  # set for symlinks and junctions, clear for e.g. OneDrive placeholders


def _match_any(name: str, patterns) -> str | None:
    lowered = name.lower()
    return next((p for p in patterns if fnmatch.fnmatchcase(lowered, p)), None)


# -- path safety -------------------------------------------------------------


def normalize_rel(path, allow_root: bool = False) -> str:
    """Return a clean "a/b" path or raise. The rules are the same on every OS, so what passes on
    Linux cannot turn into a device name, alternate data stream or traversal on Windows."""
    if not isinstance(path, str):
        raise SafeBoxError("PATH_INVALID", "path must be a string")
    if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in path):
        raise SafeBoxError("PATH_INVALID", "path contains control or undecodable characters")
    unified = path.replace("\\", "/")
    if unified.startswith("/") or re.match(r"^[A-Za-z]:", unified):
        raise SafeBoxError("PATH_ESCAPE", f"absolute paths are not allowed: {path!r}")
    parts = []
    for part in unified.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise SafeBoxError("PATH_ESCAPE", f"'..' is not allowed: {path!r}")
        if ":" in part or part[-1] in ". " or _WINDOWS_RESERVED.match(part):
            raise SafeBoxError("PATH_INVALID", f"name is unsafe on Windows: {part!r}")
        if os.name == "nt" and re.search(r"~\d", part):
            raise SafeBoxError("PATH_INVALID", f"8.3 short names are not allowed: {part!r}")
        parts.append(part)
    if not parts and not allow_root:
        raise SafeBoxError("PATH_INVALID", "path is empty")
    return "/".join(parts)


def is_redirect(st) -> bool:
    """True for symlinks and for Windows junctions / other name-surrogate reparse points."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & _REPARSE_ATTRIBUTE:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag == 0 or bool(tag & _NAME_SURROGATE)
    return False


def resolve_in_root(root: Path, rel: str) -> Path:
    """Join root and rel, refusing to pass through a link at any existing component."""
    rel = normalize_rel(rel, allow_root=True)
    current = Path(root)
    parts = rel.split("/") if rel else []
    for index, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return current.joinpath(*parts[index + 1 :])
        except OSError as exc:
            raise SafeBoxError("PATH_INVALID", f"cannot inspect {rel!r}: {exc.strerror}") from exc
        if is_redirect(st):
            raise SafeBoxError("SYMLINK_REJECTED", f"{'/'.join(parts[: index + 1])!r} is a symlink or junction")
        if index < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise SafeBoxError("PATH_INVALID", f"{'/'.join(parts[: index + 1])!r} is not a directory")
    return current


# -- .gitignore --------------------------------------------------------------


def _gitignore_regex(pattern: str) -> str:
    out, i, n = [], 0, len(pattern)
    while i < n:
        at_segment_start = i == 0 or pattern[i - 1] == "/"
        if at_segment_start and pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif at_segment_start and pattern[i:] == "**":
            out.append(".*" if i == 0 else ".+")
            i += 2
        elif pattern[i] == "*":
            while i < n and pattern[i] == "*":
                i += 1
            out.append("[^/]*")
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        elif pattern[i] == "[" and (end := pattern.find("]", i + 2)) != -1:
            body = pattern[i + 1 : end]
            negate = body[0] in "!^"
            body = (body[1:] if negate else body).replace("\\", "\\\\").replace("[", "\\[")
            out.append(f"(?!/)[{'^' if negate else ''}{body}]")
            i = end + 1
        elif pattern[i] == "\\" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return "".join(out)


class GitIgnore:
    """The .gitignore files of a workspace, keyed by directory ("" is the root). Last match wins."""

    def __init__(self, texts: dict[str, str] | None = None):
        self.texts: dict[str, str] = {}
        self._rules: list[tuple] = []
        for directory in sorted(texts or {}, key=lambda d: (d.count("/") + bool(d), d)):
            self.add(directory, texts[directory])

    def add(self, directory: str, text: str) -> None:
        self.texts[directory] = text
        for line in text.lstrip("\ufeff").splitlines():
            line = re.sub(r"(?<!\\) +$", "", line)
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:]
            directory_only = line.endswith("/")
            line = line.rstrip("/")
            if not line:
                continue
            anchored = "/" in line
            body = _gitignore_regex(line.lstrip("/"))
            try:
                regex = re.compile(body if anchored else "(?:.*/)?" + body, re.I if os.name == "nt" else 0)
            except re.error:
                continue
            self._rules.append((directory, regex, negated, directory_only))

    def match(self, rel: str, is_dir: bool) -> bool:
        ignored = False
        for directory, regex, negated, directory_only in self._rules:
            if directory_only and not is_dir:
                continue
            if directory:
                if not rel.startswith(directory + "/"):
                    continue
                local = rel[len(directory) + 1 :]
            else:
                local = rel
            if regex.fullmatch(local):
                ignored = not negated
        return ignored


# -- filter ------------------------------------------------------------------


class CopyFilter:
    """Decides what may enter the sandbox, and what may come back out."""

    def __init__(self, gitignore: GitIgnore | None = None, extra_excludes=()):
        self.gitignore = gitignore or GitIgnore()
        self.extra = tuple(p.lower() for p in extra_excludes)

    def exclude_reason(self, rel: str, is_dir: bool) -> str | None:
        """Judge one path whose parents have already been accepted."""
        name = rel.rsplit("/", 1)[-1]
        if name.lower() in VCS_NAMES:
            return "vcs_metadata"
        if hit := _match_any(name, SECRET_PATTERNS):
            return f"secret_name:{hit}"
        if hit := _match_any(name, NOISE_PATTERNS):
            return f"noise:{hit}"
        if hit := _match_any(name, self.extra) or _match_any(rel, self.extra):
            return f"user_exclude:{hit}"
        if self.gitignore.match(rel, is_dir):
            return "gitignore"
        return None

    def exclude_reason_deep(self, rel: str) -> str | None:
        """Judge a file path including each of its parent directories."""
        parts = rel.split("/")
        for i in range(1, len(parts) + 1):
            if reason := self.exclude_reason("/".join(parts[:i]), is_dir=i < len(parts)):
                return reason
        return None


def is_pruned(rel: str) -> bool:
    """VCS metadata and caches: never listed, never diffed, never written back."""
    return any(p.lower() in VCS_NAMES or _match_any(p, NOISE_PATTERNS) for p in rel.split("/"))


def secret_reason(rel: str) -> str | None:
    return next((hit for p in rel.split("/") if (hit := _match_any(p, SECRET_PATTERNS))), None)


def sensitive_reason(rel: str) -> str | None:
    parts = rel.split("/")
    if parts[0].lower() in ("tests", "test"):
        return "tests"
    return next((hit for p in parts if (hit := _match_any(p, SENSITIVE_PATTERNS))), None)


def glob_match(rel: str, patterns) -> str | None:
    """User globs: match the path, its file name, or anything under a named directory."""
    for pattern in patterns:
        clean = pattern.replace("\\", "/").rstrip("/")
        if (
            fnmatch.fnmatchcase(rel.lower(), clean.lower())
            or fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1].lower(), clean.lower())
            or rel.lower().startswith(clean.lower() + "/")
        ):
            return pattern
    return None
