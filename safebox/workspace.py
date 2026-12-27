"""Workspace scanning, manifests and the hybrid diff.

A manifest maps "a/b.py" -> {"type", "size", "sha256", "exec"}. The file tree is
the truth for Git and non-Git folders alike; Git is never run on the host folder.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import stat
from pathlib import Path

from .errors import SafeBoxError
from .policy import SECRET_CONTENT, CopyFilter, GitIgnore, is_redirect, normalize_rel, resolve_in_root

MAX_FILES = 20_000
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_TEXT_DIFF_BYTES = 1024 * 1024
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)


def read_bytes(path: Path, limit: int = MAX_FILE_BYTES) -> tuple[bytes, os.stat_result]:
    """Read a regular file without following a final symlink, bounded by limit."""
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SafeBoxError("NOT_A_FILE", f"{path.name} is not a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise SafeBoxError("FILE_TOO_LARGE", f"{path.name} is larger than {limit} bytes")
    return data, st


def entry_for(data: bytes, executable: bool = False) -> dict:
    return {
        "type": "file",
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        # Windows has no executable bit, so it never counts as a change there.
        "exec": bool(executable) and os.name != "nt",
    }


def tree_hash(manifest: dict) -> str:
    rows = [[p, m["type"], m["sha256"], m["exec"]] for p, m in sorted(manifest.items())]
    return hashlib.sha256(json.dumps(rows, ensure_ascii=False).encode()).hexdigest()


def hash_host_file(root: Path, rel: str) -> dict | None:
    """Manifest entry of a file under root, or None if it does not exist."""
    path = resolve_in_root(root, rel)
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            return {"type": "dir", "size": 0, "sha256": None, "exec": False}
        data, st = read_bytes(path)
    except FileNotFoundError:
        return None
    except SafeBoxError:
        return {"type": "other", "size": -1, "sha256": None, "exec": False}
    return entry_for(data, st.st_mode & 0o100)


def scan_host(root: Path, extra_excludes=(), dest: Path | None = None) -> dict:
    """Walk the host folder through the filter. With dest, also copy the accepted files there.

    The recorded hash is that of the bytes actually read, so copy and snapshot cannot disagree.
    """
    gitignore = GitIgnore()
    rules = CopyFilter(gitignore, extra_excludes)
    files: dict[str, dict] = {}
    excluded: list[dict] = []
    total = 0

    def visit(directory: Path, prefix: str) -> None:
        nonlocal total
        ignore_file = directory / ".gitignore"
        try:
            if not is_redirect(os.lstat(ignore_file)):
                text = read_bytes(ignore_file)[0].decode("utf-8", "replace")
                gitignore.add(prefix.rstrip("/"), text)
        except FileNotFoundError:
            pass
        for name in sorted(os.listdir(directory)):
            rel, path = prefix + name, directory / name
            try:
                st = os.lstat(path)
            except OSError as exc:
                excluded.append({"path": rel, "reason": f"unreadable:{type(exc).__name__}"})
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            shown = rel + "/" if is_dir else rel
            reason = rules.exclude_reason(rel, is_dir)
            if reason is None and is_redirect(st):
                reason = "symlink_or_junction"
            if reason is None:
                try:
                    if normalize_rel(rel) != rel:
                        reason = "unsafe_name"
                except SafeBoxError:
                    reason = "unsafe_name"
            if reason is None and not is_dir and not stat.S_ISREG(st.st_mode):
                reason = "special_file"
            if reason is None and is_dir:
                try:
                    visit(path, rel + "/")
                    continue
                except PermissionError:
                    reason = "unreadable:PermissionError"
            if reason is None and st.st_size > MAX_FILE_BYTES:
                reason = "too_large"
            data = b""
            if reason is None:
                try:
                    data, st = read_bytes(path)
                except (OSError, SafeBoxError) as exc:
                    reason = f"unreadable:{type(exc).__name__}"
            if reason is None and SECRET_CONTENT.search(data):
                reason = "secret_content"
            if reason is not None:
                excluded.append({"path": shown.encode("utf-8", "replace").decode(), "reason": reason})
                continue
            total += len(data)
            if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                raise SafeBoxError(
                    "WORKSPACE_TOO_LARGE",
                    f"more than {MAX_FILES} files or {MAX_TOTAL_BYTES} bytes; choose a smaller folder or add excludes",
                )
            files[rel] = entry_for(data, st.st_mode & 0o100)
            if dest is not None:
                write_new(dest, rel, data, files[rel]["exec"])

    visit(Path(root), "")
    return {"files": files, "excluded_files": excluded, "gitignore": gitignore.texts}


def write_new(root: Path, rel: str, data: bytes, executable: bool = False) -> None:
    target = resolve_in_root(root, rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o755 if executable else 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def check_tree(root: Path, manifest: dict, code: str) -> None:
    """Raise if SafeBox's own copy no longer matches the hashes in the ledger."""
    for rel, want in manifest.items():
        have = hash_host_file(root, rel)
        if have is None or have["sha256"] != want["sha256"]:
            raise SafeBoxError(code, f"stored copy of {rel!r} does not match the ledger")


# -- diff --------------------------------------------------------------------


def _as_text(data: bytes) -> str | None:
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _lines(text: str) -> list[str]:
    """Split on \n only. str.splitlines() also splits on \r, \f and U+2028, which corrupts patches."""
    lines = [line + "\n" for line in text.split("\n")]
    lines[-1] = lines[-1][:-1]
    return lines if lines[-1] else lines[:-1]


def file_patch(rel: str, old: bytes | None, new: bytes | None, old_exec=False, new_exec=False) -> tuple[str, bool]:
    """Return (git-apply compatible patch, is_binary)."""
    tab = "\t" if " " in rel else ""
    head = [f"diff --git a/{rel} b/{rel}\n"]
    if old is None:
        head.append(f"new file mode {'100755' if new_exec else '100644'}\n")
    elif new is None:
        head.append(f"deleted file mode {'100755' if old_exec else '100644'}\n")
    elif old_exec != new_exec:
        head += [f"old mode {'100755' if old_exec else '100644'}\n", f"new mode {'100755' if new_exec else '100644'}\n"]
    if old == new:
        return "".join(head), False
    old_text, new_text = _as_text(old or b""), _as_text(new or b"")
    if old_text is None or new_text is None:
        return "".join(head) + f"Binary files a/{rel} and b/{rel} differ\n", True
    if max(len(old or b""), len(new or b"")) > MAX_TEXT_DIFF_BYTES:
        return "".join(head) + f"# {rel}: too large for a text diff, compare hashes\n", False
    body = []
    for line in difflib.unified_diff(
        _lines(old_text),
        _lines(new_text),
        "/dev/null" if old is None else f"a/{rel}{tab}",
        "/dev/null" if new is None else f"b/{rel}{tab}",
    ):
        body.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(head + body), False


def build_diff(old_root: Path, new_root: Path, old: dict, new: dict) -> dict:
    """Compare two manifests; returns the full change list plus readable patches."""
    result: dict = {"added": [], "modified": [], "deleted": [], "binary": [], "changes": []}
    patches = []
    for rel in sorted(old.keys() | new.keys()):
        before, after = old.get(rel), new.get(rel)
        if before and after and (before["sha256"], before["exec"]) == (after["sha256"], after["exec"]):
            continue
        action = "added" if before is None else "deleted" if after is None else "modified"
        old_data = read_bytes(resolve_in_root(old_root, rel))[0] if before else None
        new_data = read_bytes(resolve_in_root(new_root, rel))[0] if after else None
        patch, binary = file_patch(
            rel, old_data, new_data, bool(before and before["exec"]), bool(after and after["exec"])
        )
        result[action].append(rel)
        if binary:
            result["binary"].append(rel)
        result["changes"].append({"path": rel, "action": action, "binary": binary, "before": before, "after": after})
        patches.append(patch)
    result["text"] = "".join(patches)
    return result
