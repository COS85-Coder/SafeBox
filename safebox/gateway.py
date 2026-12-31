"""Gateway: the only code that moves task state, serves agent tools, or writes to the host folder."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from . import ledger as L
from .errors import SafeBoxError
from .policy import (
    CopyFilter,
    GitIgnore,
    glob_match,
    normalize_rel,
    resolve_in_root,
    secret_reason,
    sensitive_reason,
)
from .profiles import parse_command
from .sandbox import SandboxAdapter, make_adapter, remove_tree
from .verifier import run_checks
from .workspace import (
    build_diff,
    check_tree,
    file_patch,
    hash_host_file,
    read_bytes,
    scan_host,
    tree_hash,
    write_new,
)

READ_CAP = 256 * 1024
WRITE_CAP = 1024 * 1024
DIFF_CAP = 256 * 1024
LIST_CAP = 2000
READ_TOOLS = frozenset({"list_files", "read_file", "get_diff"})


def default_home() -> Path:
    return Path(os.environ.get("SAFEBOX_HOME") or Path.home() / ".safebox")


def _clip(value, limit: int = 2 * WRITE_CAP):
    """Arguments go into the ledger in full unless they are absurdly large."""
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8", "replace")
    if len(raw) <= limit:
        return json.loads(raw)
    return {"oversized_args": True, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class Gateway:
    def __init__(self, home: Path | None = None, adapter_factory=make_adapter):
        self.home = Path(home or default_home()).resolve()
        self.home.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.home / "locks").mkdir(exist_ok=True)
        self.ledger = L.Ledger(self.home / "ledger.sqlite3")
        self._factory = adapter_factory

    def close(self) -> None:
        self.ledger.close()

    # -- small helpers -----------------------------------------------------

    def _dir(self, task_id: str, name: str = "") -> Path:
        return self.home / "tasks" / task_id / name

    def _adapter(self, task: dict) -> SandboxAdapter:
        return self._factory(task["adapter"], self.home, task["config"].get("image"))

    @staticmethod
    def _ref(task_id: str) -> str:
        return "safebox-" + task_id

    def _filter(self, task: dict) -> CopyFilter:
        # Rules frozen at init: an agent editing .gitignore cannot change what is allowed back out.
        return CopyFilter(GitIgnore(task["config"]["gitignore"]), task["config"]["excludes"])

    def _base(self, task_id: str) -> dict:
        snapshot = self.ledger.get_snapshot(task_id, "host_original")
        if snapshot is None:
            raise SafeBoxError("INVALID_STATE", "the task has no original snapshot")
        return snapshot["manifest"]

    @contextmanager
    def _lock(self, task_id: str, wait: float = 5.0, *, must_exist: bool = True):
        """One operation per task, across processes. The OS drops the lock if the holder dies, which is
        how a crash is told apart from work still in progress. init passes must_exist=False so it can
        hold the lock before the task row exists."""
        if must_exist:
            self.ledger.get_task(task_id)
        handle = open(self.home / "locks" / f"{task_id}.lock", "a+b")
        deadline = time.monotonic() + wait
        try:
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt

                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise SafeBoxError("BUSY", "another operation on this task is still running") from None
                    time.sleep(0.05)
            yield
        finally:
            handle.close()  # releases the lock

    def _settle(self, task_id: str) -> dict:
        """With the lock held: flag interrupted work, expire overdue tasks, return the current row."""
        task = self.ledger.get_task(task_id)
        state = task["state"]
        intent = self.ledger.open_entry(task_id, "intent")
        if state == L.CREATED:
            self.ledger.transition(task_id, L.FAILED, "init was interrupted; the host folder was not touched")
        elif state in (L.VERIFYING, L.COMMITTING) or (state == L.RUNNING and intent):
            detail = {"interrupted": state}
            if intent:
                detail["tool"] = intent["tool_name"]
                self.ledger.append_event(
                    task_id,
                    "interrupted",
                    tool=intent["tool_name"],
                    ref_seq=intent["seq"],
                    ok=False,
                    error_code="INTERRUPTED",
                )
            self.ledger.transition(task_id, L.RECOVERY_REQUIRED, f"interrupted during {state}; nothing re-run", detail)
        elif state in (L.RUNNING, L.AWAITING_APPROVAL) and time.time() > task["expires_at"]:
            self.ledger.transition(task_id, L.EXPIRED, "time limit reached")
        return self.ledger.get_task(task_id)

    def recover(self) -> list[dict]:
        """Run at start-up. Marks crashed tasks; never repeats or finishes their work by itself."""
        flagged = []
        for task in self.ledger.list_tasks():
            if task["state"] in L.TERMINAL or task["state"] == L.RECOVERY_REQUIRED:
                continue
            try:
                with self._lock(task["id"], wait=0):
                    after = self._settle(task["id"])
            except SafeBoxError as exc:
                if exc.code == "BUSY":
                    continue  # alive in another process
                raise
            if after["state"] != task["state"]:
                flagged.append(after)
        return flagged

    @staticmethod
    def _expect(task: dict, *states: str) -> None:
        if task["state"] not in states:
            hint = {
                L.AWAITING_APPROVAL: "it is waiting for human approval; 'safebox resume' reopens it for edits",
                L.RECOVERY_REQUIRED: "it was interrupted; use 'safebox resume' or 'safebox rollback'",
            }.get(task["state"], "allowed: " + ", ".join(states))
            raise SafeBoxError("INVALID_STATE", f"task is {task['state']}: {hint}")

    # -- init ----------------------------------------------------------------

    def _workspace_root(self, workspace) -> Path:
        try:
            root = Path(workspace).resolve(strict=True)
        except OSError:
            raise SafeBoxError("WORKSPACE_INVALID", f"no such folder: {workspace}") from None
        if not root.is_dir():
            raise SafeBoxError("WORKSPACE_INVALID", f"not a folder: {root}")
        if root == Path(root.anchor) or root == Path.home().resolve():
            raise SafeBoxError("WORKSPACE_INVALID", "refusing a whole drive or home folder; choose a project folder")
        if root == self.home or root in self.home.parents or self.home in root.parents:
            raise SafeBoxError("WORKSPACE_INVALID", f"the workspace and SafeBox data ({self.home}) must not overlap")
        return root

    def preview(self, workspace, excludes=()) -> dict:
        """What init would copy and leave out. Writes nothing."""
        return scan_host(self._workspace_root(workspace), excludes)

    def init_task(
        self,
        workspace,
        *,
        checks: list[dict],
        adapter: str = "docker",
        step_budget: int = 100,
        ttl_seconds: int = 24 * 3600,
        protected=(),
        excludes=(),
        image: str | None = None,
    ) -> str:
        root = self._workspace_root(workspace)
        if not checks:
            raise SafeBoxError("INVALID_ARGS", "at least one verification check is required")
        for check in checks:
            parse_command(check)
        if step_budget < 1 or ttl_seconds < 1:
            raise SafeBoxError("INVALID_ARGS", "step budget and time limit must be positive")
        task_id = secrets.token_hex(4)
        base = self._dir(task_id, "base")
        base.mkdir(parents=True)
        scan = scan_host(root, excludes, dest=base)
        if not scan["files"]:
            remove_tree(self._dir(task_id))
            raise SafeBoxError("WORKSPACE_INVALID", "no file is left to copy after filtering")
        config = {
            "checks": checks,
            "protected": list(protected),
            "excludes": list(excludes),
            "gitignore": scan["gitignore"],
            "image": image,
        }
        # Hold the lock before the CREATED row appears, so a concurrent recover() sees the task as
        # busy instead of marking this fresh init as interrupted.
        with self._lock(task_id, must_exist=False):
            self.ledger.create_task(task_id, root, adapter, config, step_budget, ttl_seconds)
            self.ledger.save_snapshot(task_id, "host_original", tree_hash(scan["files"]), scan["files"])
            self.ledger.append_event(
                task_id,
                "copy_manifest",
                ok=True,
                result={"copied_files": sorted(scan["files"]), "excluded_files": scan["excluded_files"]},
            )
            try:
                self._adapter(self.ledger.get_task(task_id)).create(self._ref(task_id), base)
            except (SafeBoxError, OSError) as exc:
                self.ledger.transition(task_id, L.FAILED, f"sandbox could not be created: {exc}")
                raise
            self.ledger.transition(task_id, L.RUNNING, "sandbox ready")
        return task_id

    # -- agent tools -----------------------------------------------------------

    def call_tool(self, task_id: str, tool: str, args) -> dict:
        """Run one agent tool. Always returns the envelope and always leaves a ledger row."""
        started = time.monotonic()
        seq = None

        def finish(ok, code, data, diagnostics) -> dict:
            envelope = {
                "ok": ok,
                "error_code": code,
                "data": data,
                "diagnostics": diagnostics,
                "remaining_steps": self.ledger.get_task(task_id)["remaining_steps"],
            }
            self.ledger.append_event(
                task_id,
                "tool_call",
                tool=str(tool)[:100],
                args=_clip(args),
                result=envelope,
                duration_ms=round((time.monotonic() - started) * 1000, 1),
                ok=ok,
                error_code=code,
                ref_seq=seq,
            )
            return envelope

        try:
            with self._lock(task_id):
                try:
                    handler = getattr(self, f"_tool_{tool}", None) if tool in TOOL_FIELDS else None
                    if handler is None:
                        raise SafeBoxError("UNKNOWN_TOOL", f"tools: {', '.join(TOOL_FIELDS)}")
                    task = self._settle(task_id)
                    self._expect(task, *((L.RUNNING, L.AWAITING_APPROVAL) if tool in READ_TOOLS else (L.RUNNING,)))
                    raw = json.dumps(args, sort_keys=True, default=str).encode()
                    seq = self.ledger.begin_call(task_id, tool, {"args_sha256": hashlib.sha256(raw).hexdigest()})
                    args_ok = _check_fields(tool, args)
                    adapter = self._adapter(task)
                    if tool != "reset_workspace":
                        adapter.wake(self._ref(task_id))
                    return finish(*handler(task, adapter, args_ok))
                except SafeBoxError as exc:
                    return finish(False, exc.code, exc.data, exc.message)
                except Exception as exc:  # the agent gets a clean error; the type is kept for debugging
                    return finish(False, "INTERNAL_ERROR", None, f"{type(exc).__name__}: {exc}")
        except SafeBoxError as exc:
            if exc.code == "TASK_NOT_FOUND":
                raise
            return finish(False, exc.code, None, exc.message)

    @staticmethod
    def _agent_path(raw, allow_root=False) -> str:
        rel = normalize_rel(raw, allow_root)
        if rel.split("/")[0].lower() == ".git" or "/.git/" in f"/{rel.lower()}/":
            raise SafeBoxError("PATH_DENIED", ".git is not available")
        if hit := secret_reason(rel):
            raise SafeBoxError("SECRET_PATH", f"{rel!r} matches the secret rule {hit!r}; it is never copied in or out")
        return rel

    def _tool_list_files(self, task, adapter, args):
        rel = self._agent_path(args.get("path", "."), allow_root=True)
        ref = self._ref(task["id"])
        adapter.check_path(ref, rel)
        snapshot = adapter.snapshot(ref)
        prefix = rel + "/" if rel else ""
        rows = [
            {"path": p, "type": "file", "size": m["size"]}
            for p, m in snapshot["files"].items()
            if p == rel or p.startswith(prefix)
        ]
        rows += [
            {"path": u["path"], "type": u["reason"], "size": None}
            for u in snapshot["unsafe"]
            if u["path"] == rel or u["path"].startswith(prefix)
        ]
        if rel and not rows:
            raise SafeBoxError("NOT_FOUND", f"nothing at {rel!r}")
        rows.sort(key=lambda r: r["path"])
        cut = len(rows) > LIST_CAP
        note = f"{len(rows)} files" + (f", first {LIST_CAP} shown; pass a sub-folder as path" if cut else "")
        return True, None, {"files": rows[:LIST_CAP], "total": len(rows), "truncated": cut}, note

    def _tool_read_file(self, task, adapter, args):
        rel = self._agent_path(args["path"])
        data = adapter.read_file(self._ref(task["id"]), rel)
        info = {"path": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        try:
            if b"\0" in data:
                raise ValueError
            lines = data.decode("utf-8").split("\n")
        except ValueError:
            return False, "NOT_UTF8", info, "binary or non-UTF-8 file; content not shown"
        start = args.get("start_line", 1)
        if start < 1 or args.get("max_lines", 1) < 1:
            raise SafeBoxError("INVALID_ARGS", "start_line and max_lines start at 1")
        chosen = lines[start - 1 :][: args.get("max_lines", len(lines))]
        content = "\n".join(chosen).encode()
        cut = len(content) > READ_CAP
        info.update(
            content=content[:READ_CAP].decode("utf-8", "ignore"),
            start_line=start,
            total_lines=len(lines),
            truncated=cut,
        )
        return True, None, info, f"cut at {READ_CAP} bytes; use start_line and max_lines" if cut else ""

    def _tool_patch_file(self, task, adapter, args):
        rel = self._agent_path(args["path"])
        if hit := glob_match(rel, task["config"]["protected"]):
            raise SafeBoxError("PROTECTED_PATH", f"{rel!r} is protected by {hit!r}")
        modes = [m for m in ("edits", "content", "delete") if m in args]
        if len(modes) != 1:
            raise SafeBoxError("INVALID_ARGS", "give exactly one of: edits, content, delete")
        ref = self._ref(task["id"])
        try:
            old = adapter.read_file(ref, rel)
        except SafeBoxError as exc:
            if exc.code != "NOT_FOUND" or modes[0] != "content":
                raise
            old = None
        notes = []
        if modes[0] == "delete":
            if args["delete"] is not True:
                raise SafeBoxError("INVALID_ARGS", "delete must be true")
            adapter.delete_file(ref, rel)
            return True, None, {"path": rel, "action": "deleted"}, ""
        crlf = bool(old) and b"\r\n" in old and b"\n" not in old.replace(b"\r\n", b"")

        def native(text: str) -> str:
            """Agents send \n; keep a CRLF file CRLF instead of mixing line endings."""
            if crlf and "\n" in text and "\r\n" not in text:
                if not notes:
                    notes.append("kept CRLF line endings")
                return text.replace("\n", "\r\n")
            return text

        if modes[0] == "content":
            new_text = native(args["content"])
        else:
            try:
                new_text = old.decode("utf-8")
            except UnicodeDecodeError:
                raise SafeBoxError("NOT_UTF8", f"{rel!r} is not UTF-8 text") from None
            if not args["edits"]:
                raise SafeBoxError("INVALID_ARGS", "edits is empty")
            for number, edit in enumerate(args["edits"], 1):
                if (
                    not isinstance(edit, dict)
                    or set(edit) != {"old", "new"}
                    or not all(isinstance(v, str) for v in edit.values())
                    or not edit["old"]
                ):
                    raise SafeBoxError("INVALID_ARGS", f"edit {number} must be an object with strings old and new")
                find = native(edit["old"])
                count = new_text.count(find)
                if count != 1:
                    raise SafeBoxError(
                        "NO_MATCH" if count == 0 else "AMBIGUOUS_MATCH",
                        f"edit {number}: old text found {count} times, expected once; no edit was applied",
                    )
                new_text = new_text.replace(find, native(edit["new"]))
        try:
            new = new_text.encode("utf-8")
        except UnicodeEncodeError:
            raise SafeBoxError("INVALID_ARGS", "text contains characters that UTF-8 cannot store") from None
        if len(new) > WRITE_CAP:
            raise SafeBoxError("FILE_TOO_LARGE", f"files written by the agent are limited to {WRITE_CAP} bytes")
        if self._filter(task).exclude_reason_deep(rel):
            notes.append("this path is ignored, so it stays in the sandbox and will not be committed")
        adapter.write_file(ref, rel, new)
        patch, _ = file_patch(rel, old, new)
        return (
            True,
            None,
            {
                "path": rel,
                "action": "created" if old is None else "modified",
                "size": len(new),
                "sha256": hashlib.sha256(new).hexdigest(),
                "patch": patch[:8192],
            },
            "; ".join(notes),
        )

    def _tool_run_command(self, task, adapter, args):
        command = parse_command(args)
        result = adapter.exec(self._ref(task["id"]), command)
        data = {
            "profile": command.profile.name,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "truncated": result.truncated,
        }
        if result.timed_out:
            return False, "TIMEOUT", data, f"killed after {command.timeout}s"
        if result.exit_code == 0:
            return True, None, data, "exit 0"
        lines = (result.stdout + "\n" + result.stderr).splitlines()
        key = [ln.strip()[:300] for ln in lines if re.match(r"(FAILED |ERROR |E  |\w*(Error|Exception)\b)", ln)]
        tail = [ln.strip()[:300] for ln in lines if ln.strip()][-3:]
        return False, "NONZERO_EXIT", data, f"exit {result.exit_code}\n" + "\n".join(key[:8] or tail)

    def _tool_get_diff(self, task, adapter, _args):
        view = self._collect(task, adapter, "preview")
        remove_tree(self._dir(task["id"], "preview"))
        diff = view["diff"]
        text = diff["text"].encode()
        last = self.ledger.latest_verification(task["id"])
        data = {
            **{k: diff[k] for k in ("added", "modified", "deleted", "binary", "changes")},
            "not_committed": view["suppressed"],
            "unsafe": view["unsafe"],
            "warnings": view["warnings"],
            "patch": text[:DIFF_CAP].decode("utf-8", "ignore"),
            "patch_truncated": len(text) > DIFF_CAP,
            "last_verification": None
            if last is None
            else {
                "verdict": last["verdict"],
                "for_current_files": last["tree_hash"] == view["tree_hash"],
            },
        }
        note = f"{len(diff['changes'])} changed files"
        if view["unsafe"]:
            note += "; links or special files present: verification will fail until they are removed"
        return True, None, data, note

    def _tool_reset_workspace(self, task, adapter, _args):
        base = self._dir(task["id"], "base")
        check_tree(base, self._base(task["id"]), "BASELINE_TAMPERED")
        adapter.reset(self._ref(task["id"]), base)
        return (
            True,
            None,
            {"restored_files": len(self._base(task["id"]))},
            "files are back to the start; history is kept",
        )

    # -- candidate tree ----------------------------------------------------------

    def _collect(self, task: dict, adapter: SandboxAdapter, folder: str) -> dict:
        """Export the sandbox to a host-side folder, keeping only what may be committed."""
        base_dir, dest = self._dir(task["id"], "base"), self._dir(task["id"], folder)
        base = self._base(task["id"])
        check_tree(base_dir, base, "BASELINE_TAMPERED")
        remove_tree(dest)
        dest.mkdir(parents=True)
        rules = self._filter(task)
        # A file that was copied in stays in scope; a new one has to pass the same filter as at init.
        suppressed: dict[str, str] = {}

        def select(rel: str) -> bool:
            if rel not in base and (reason := rules.exclude_reason_deep(rel)):
                suppressed[rel] = reason
                return False
            return True

        snapshot = adapter.snapshot(self._ref(task["id"]), dest, select)
        files = {p: m for p, m in snapshot["files"].items() if p not in suppressed}
        return self._describe(task, base, files, dest, snapshot["unsafe"], suppressed)

    def _describe(self, task, base, files, dest, unsafe=(), suppressed=None) -> dict:
        diff = build_diff(self._dir(task["id"], "base"), dest, base, files)
        warnings, protected = [], []
        for change in diff["changes"]:
            if hit := sensitive_reason(change["path"]):
                warnings.append(f"{change['action']} {change['path']}: affects tests, build or tooling ({hit})")
            if glob_match(change["path"], task["config"]["protected"]):
                protected.append(change["path"])
        return {
            "files": files,
            "tree_hash": tree_hash(files),
            "diff": diff,
            "unsafe": list(unsafe),
            "suppressed": [{"path": p, "reason": r} for p, r in sorted((suppressed or {}).items())],
            "warnings": warnings,
            "protected": protected,
        }

    def peek_diff(self, task_id: str) -> dict:
        """The human's view of the current sandbox. Costs no agent step."""
        with self._lock(task_id):
            task = self._settle(task_id)
            self._expect(task, L.RUNNING, L.AWAITING_APPROVAL, L.RECOVERY_REQUIRED)
            adapter = self._adapter(task)
            adapter.wake(self._ref(task_id))
            view = self._collect(task, adapter, "preview")
            remove_tree(self._dir(task_id, "preview"))
            return view

    # -- verify ------------------------------------------------------------------

    def verify(self, task_id: str, *, spend_step: bool = False) -> dict:
        """Freeze the candidate, run the configured checks on a clean copy, record the verdict.

        spend_step is for agent-initiated runs; a human at the terminal is not charged.
        """
        with self._lock(task_id):
            task = self._settle(task_id)
            self._expect(task, L.RUNNING)
            adapter = self._adapter(task)
            adapter.wake(self._ref(task_id))
            view = self._collect(task, adapter, "candidate")
            if not view["diff"]["changes"] and not view["unsafe"]:
                raise SafeBoxError("NO_CHANGES", "the sandbox matches the original; there is nothing to verify")
            # Raises BUDGET_EXHAUSTED before any state change.
            seq = (
                self.ledger.begin_call(task_id, "safebox_commit", {"tree_hash": view["tree_hash"]})
                if spend_step
                else None
            )
            self.ledger.save_snapshot(task_id, "candidate", view["tree_hash"], view["files"])
            self.ledger.transition(task_id, L.VERIFYING, "checks started")
            if view["unsafe"]:
                verdict, report = "FAIL", {"checks": [], "error": "unsafe entries", "unsafe": view["unsafe"]}
            elif view["protected"]:
                verdict, report = "FAIL", {"checks": [], "error": "protected files changed", "paths": view["protected"]}
            else:
                verdict, report = run_checks(
                    adapter, self._ref(task_id) + "-verify", self._dir(task_id, "candidate"), task["config"]["checks"]
                )
            self.ledger.finish_verification(task_id, view["tree_hash"], verdict, report)
            if seq is not None:
                # Closes the intent so _settle does not take it for interrupted work.
                self.ledger.append_event(
                    task_id, "verify_done", tool="safebox_commit", ref_seq=seq, ok=verdict == "PASS"
                )
            return {
                "verdict": verdict,
                "tree_hash": view["tree_hash"],
                "report": report,
                "changes": view["diff"]["changes"],
            }

    # -- review and commit ---------------------------------------------------------

    def _candidate(self, task: dict) -> dict:
        """The verified tree, re-checked against the ledger."""
        verdict = self.ledger.latest_verification(task["id"])
        if verdict is None or verdict["verdict"] != "PASS":
            raise SafeBoxError("VERIFICATION_REQUIRED", "the latest verification is not a PASS")
        snapshot = self.ledger.get_snapshot(task["id"], "candidate")
        if snapshot is None or snapshot["tree_hash"] != verdict["tree_hash"]:
            raise SafeBoxError("VERIFICATION_REQUIRED", "the PASS belongs to different files")
        base = self._base(task["id"])
        candidate = self._dir(task["id"], "candidate")
        check_tree(self._dir(task["id"], "base"), base, "BASELINE_TAMPERED")
        check_tree(candidate, snapshot["manifest"], "CANDIDATE_TAMPERED")
        return self._describe(task, base, snapshot["manifest"], candidate)

    def review(self, task_id: str) -> dict:
        """Exactly what approval would write, for the human to read."""
        with self._lock(task_id):
            task = self._settle(task_id)
            self._expect_verified(task)
            view = self._candidate(task)
            root, base = Path(task["workspace"]), self._base(task_id)
            changed = {c["path"] for c in view["diff"]["changes"]}
            view["unsafe_host_paths"] = self._linked(root, view["diff"]["changes"])
            view["conflicts"] = [
                p for p in self._conflicts(root, view["diff"]["changes"]) if p not in view["unsafe_host_paths"]
            ]
            view["unrelated_host_changes"] = [
                p for p in base if p not in changed and not self._same(self._look(root, p), base[p])
            ]
            return view

    def _expect_verified(self, task: dict) -> None:
        if task["state"] in (L.CREATED, L.RUNNING, L.VERIFYING):
            raise SafeBoxError("VERIFICATION_REQUIRED", "run the verifier first; it has to PASS")
        self._expect(task, L.AWAITING_APPROVAL)

    @staticmethod
    def _same(have: dict | None, want: dict | None) -> bool:
        if have is None or want is None:
            return have is want
        return (have["type"], have["sha256"], have["exec"]) == (want["type"], want["sha256"], want["exec"])

    @staticmethod
    def _look(root: Path, rel: str) -> dict | None:
        try:
            return hash_host_file(root, rel)
        except (SafeBoxError, OSError):
            return {"type": "blocked", "sha256": None, "exec": False}  # e.g. replaced by a link: never equal

    def _conflicts(self, root: Path, changes: list[dict]) -> list[str]:
        return [c["path"] for c in changes if not self._same(self._look(root, c["path"]), c["before"])]

    @staticmethod
    def _linked(root: Path, changes: list[dict]) -> list[str]:
        """Changes whose host path passes through a symlink, junction or similar redirect."""
        linked = []
        for change in changes:
            try:
                resolve_in_root(root, change["path"])
            except SafeBoxError as exc:
                if exc.code == "SYMLINK_REJECTED":
                    linked.append(change["path"])
        return linked

    def approve_and_commit(self, task_id: str, *, approved_hash: str, approver: str) -> dict:
        """Write the reviewed tree to the host. approved_hash ties the approval to what was shown."""
        with self._lock(task_id):
            task = self._settle(task_id)
            self._expect_verified(task)
            view = self._candidate(task)
            if approved_hash != view["tree_hash"]:
                raise SafeBoxError("APPROVAL_MISMATCH", "the approval is for different content; review it again")
            root, changes = Path(task["workspace"]), view["diff"]["changes"]
            self.ledger.append_event(
                task_id, "approval", args={"approver": approver, "tree_hash": approved_hash}, ok=True
            )
            if linked := self._linked(root, changes):
                self._save_patch(task_id, view)
                self.ledger.append_event(
                    task_id, "commit_aborted", result={"paths": linked}, ok=False, error_code="UNSAFE_HOST_PATH"
                )
                raise SafeBoxError(
                    "UNSAFE_HOST_PATH",
                    "the host target path contains a symlink, junction or other reparse point; nothing was written",
                    {"paths": linked, "patch": str(self._dir(task_id, "changes.patch"))},
                )
            if conflicts := self._conflicts(root, changes):
                self._save_patch(task_id, view)
                self.ledger.append_event(
                    task_id, "commit_aborted", result={"conflicts": conflicts}, ok=False, error_code="HOST_CONFLICT"
                )
                raise SafeBoxError(
                    "HOST_CONFLICT",
                    "files changed on the host since the task began; nothing was written",
                    {"conflicts": conflicts, "patch": str(self._dir(task_id, "changes.patch"))},
                )
            plan = {"changes": changes, "new_dirs": self._missing_dirs(root, changes)}
            self.ledger.transition(task_id, L.COMMITTING, "approved by " + approver)
            plan_seq = self.ledger.append_event(
                task_id, "commit_plan", args=plan, result={"patch": view["diff"]["text"]}
            )
            try:
                # Deletions first, then writes; each one is journalled after it lands.
                order = sorted(range(len(changes)), key=lambda i: (changes[i]["action"] != "deleted", i))
                for index in order:
                    self._apply(task_id, root, index, changes[index])
                    self.ledger.append_event(
                        task_id,
                        "commit_step",
                        args={"path": changes[index]["path"], "action": changes[index]["action"]},
                        ok=True,
                    )
            except Exception as exc:
                code = exc.code if isinstance(exc, SafeBoxError) else "COMMIT_FAILED"
                stuck = self._undo(task_id, root, plan)
                self._save_patch(task_id, view)
                self.ledger.append_event(
                    task_id,
                    "commit_undone",
                    result={"unresolved": stuck, "cause": str(exc)},
                    ok=not stuck,
                    error_code=code,
                    ref_seq=None if stuck else plan_seq,
                )
                self.ledger.transition(
                    task_id, L.RECOVERY_REQUIRED if stuck else L.AWAITING_APPROVAL, f"commit stopped: {code}"
                )
                raise SafeBoxError(
                    code,
                    f"commit stopped ({exc}); "
                    + (f"these files need a look: {stuck}" if stuck else "all writes were undone"),
                    {"unresolved": stuck, "patch": str(self._dir(task_id, "changes.patch"))},
                ) from exc
            self.ledger.append_event(task_id, "commit_done", ok=True, ref_seq=plan_seq)
            self.ledger.transition(task_id, L.COMMITTED, "all changes written")
            self._cleanup(task)
            return {k: view["diff"][k] for k in ("added", "modified", "deleted")} | {
                "backup": str(self._dir(task_id, "base"))
            }

    def _save_patch(self, task_id: str, view: dict) -> None:
        self._dir(task_id, "changes.patch").write_bytes(view["diff"]["text"].encode())

    @staticmethod
    def _missing_dirs(root: Path, changes) -> list[str]:
        missing = set()
        for change in changes:
            if change["action"] == "added":
                parts = change["path"].split("/")[:-1]
                for i in range(1, len(parts) + 1):
                    rel = "/".join(parts[:i])
                    if not resolve_in_root(root, rel).exists():
                        missing.add(rel)
        return sorted(missing)

    @staticmethod
    def _temp(task_id: str, target: Path, index: int) -> Path:
        return target.parent / f".safebox-{task_id}-{index}.tmp"

    def _apply(self, task_id: str, root: Path, index: int, change: dict) -> None:
        """One file: check again right before touching it, then swap in a fully written temp file."""
        rel, before, after = change["path"], change["before"], change["after"]
        if self._linked(root, [change]):
            raise SafeBoxError("UNSAFE_HOST_PATH", f"the host path of {rel!r} now contains a symlink or junction")
        if not self._same(self._look(root, rel), before):
            raise SafeBoxError("HOST_CONFLICT", f"{rel!r} changed while committing")
        target = resolve_in_root(root, rel)
        if after is None:
            target.unlink()
            return
        data = read_bytes(resolve_in_root(self._dir(task_id, "candidate"), rel))[0]
        if hashlib.sha256(data).hexdigest() != after["sha256"]:
            raise SafeBoxError("CANDIDATE_TAMPERED", f"{rel!r} does not match the verified content")
        self._swap_in(task_id, target, index, data, after["exec"], before)

    def _swap_in(self, task_id, target: Path, index: int, data: bytes, executable: bool, before: dict | None) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        temp = self._temp(task_id, target, index)
        temp.unlink(missing_ok=True)
        try:
            write_new(target.parent, temp.name, data, executable)
            with open(temp, "rb+") as handle:
                os.fsync(handle.fileno())
            if before is not None:
                mode = stat.S_IMODE(os.lstat(target).st_mode)
                if os.name != "nt" and bool(mode & 0o100) != executable:
                    mode = mode | 0o111 if executable else mode & ~0o111
                os.chmod(temp, mode)
                os.replace(temp, target)
            elif os.name == "nt":
                os.rename(temp, target)  # on Windows this fails if the target exists
            else:
                os.link(temp, target)  # the same guarantee on POSIX
        finally:
            temp.unlink(missing_ok=True)

    def _undo(self, task_id: str, root: Path, plan: dict) -> list[str]:
        """Put back every file that carries our new content. Leave anything else alone and report it."""
        stuck = []
        base = self._dir(task_id, "base")
        for index, change in enumerate(plan["changes"]):
            rel, before, after = change["path"], change["before"], change["after"]
            try:
                target = resolve_in_root(root, rel)
                self._temp(task_id, target, index).unlink(missing_ok=True)
                now = self._look(root, rel)
                if self._same(now, before):
                    continue
                if not self._same(now, after):
                    stuck.append(rel)
                elif before is None:
                    target.unlink()
                else:
                    data = read_bytes(resolve_in_root(base, rel))[0]
                    if hashlib.sha256(data).hexdigest() != before["sha256"]:
                        raise SafeBoxError("BASELINE_TAMPERED", rel)
                    self._swap_in(task_id, target, index, data, before["exec"], after)
            except (OSError, SafeBoxError):
                stuck.append(rel)
        for rel in sorted(plan["new_dirs"], reverse=True):
            try:
                resolve_in_root(root, rel).rmdir()  # only succeeds when empty
            except (OSError, SafeBoxError):
                pass
        return stuck

    # -- resume, rollback -------------------------------------------------------------

    def resume(self, task_id: str) -> str:
        """Reopen a waiting or interrupted task. A half-written commit has to be rolled back instead."""
        with self._lock(task_id):
            task = self._settle(task_id)
            self._expect(task, L.AWAITING_APPROVAL, L.RECOVERY_REQUIRED)
            plan = self.ledger.open_entry(task_id, "commit_plan")
            if plan and task["state"] == L.RECOVERY_REQUIRED:
                root, changes = Path(task["workspace"]), plan["args"]["changes"]
                seen = [(self._look(root, c["path"]), c) for c in changes]
                if all(self._same(now, c["after"]) for now, c in seen):
                    self.ledger.append_event(task_id, "commit_done", ok=True, ref_seq=plan["seq"])
                    self.ledger.transition(task_id, L.COMMITTED, "every write had landed before the interruption")
                    self._cleanup(task)
                    return L.COMMITTED
                if not all(self._same(now, c["before"]) for now, c in seen):
                    raise SafeBoxError(
                        "PARTIAL_COMMIT", "some files were written; use rollback to restore the originals"
                    )
                self._undo(task_id, root, plan["args"])  # nothing landed; clears temp files
                self.ledger.append_event(task_id, "commit_undone", ok=True, ref_seq=plan["seq"])
            self.ledger.transition(task_id, L.RUNNING, "reopened by human; needs a new verification")
            return L.RUNNING

    def rollback(self, task_id: str, cancel: bool = False) -> list[str]:
        """Drop the sandbox. If a commit was cut short, restore the host files first."""
        with self._lock(task_id):
            task = self._settle(task_id)
            self._expect(task, L.RUNNING, L.AWAITING_APPROVAL, L.RECOVERY_REQUIRED)
            restored: list[str] = []
            if plan := self.ledger.open_entry(task_id, "commit_plan"):
                root = Path(task["workspace"])
                restored = [
                    c["path"] for c in plan["args"]["changes"] if self._same(self._look(root, c["path"]), c["after"])
                ]
                stuck = self._undo(task_id, root, plan["args"])
                self.ledger.append_event(
                    task_id,
                    "commit_undone",
                    result={"unresolved": stuck},
                    ok=not stuck,
                    ref_seq=None if stuck else plan["seq"],
                )
                if stuck:
                    raise SafeBoxError(
                        "PARTIAL_COMMIT",
                        f"these files were edited after the crash and are left alone: {stuck}",
                        {"unresolved": stuck, "originals": str(self._dir(task_id, "base"))},
                    )
            self.ledger.transition(
                task_id, L.CANCELLED if cancel else L.ROLLED_BACK, "cancelled" if cancel else "rolled back"
            )
            self._cleanup(task)
            return restored

    def _cleanup(self, task: dict) -> None:
        """The outcome is already recorded, so a leftover sandbox is noted, not treated as a failure."""
        for name in ("candidate", "preview"):
            remove_tree(self._dir(task["id"], name))
        try:
            self._adapter(task).destroy(self._ref(task["id"]))
        except (SafeBoxError, OSError) as exc:
            self.ledger.append_event(task["id"], "cleanup_failed", result={"error": str(exc)}, ok=False)


# -- tool argument shapes ---------------------------------------------------------------

# name -> {field: (type, required)}; mcp_server.py publishes the matching JSON schemas.
TOOL_FIELDS: dict[str, dict[str, tuple[type, bool]]] = {
    "list_files": {"path": (str, False)},
    "read_file": {"path": (str, True), "start_line": (int, False), "max_lines": (int, False)},
    "patch_file": {"path": (str, True), "edits": (list, False), "content": (str, False), "delete": (bool, False)},
    "run_command": {"profile": (str, True), "args": (list, False), "timeout_seconds": (int, False)},
    "get_diff": {},
    "reset_workspace": {},
}


def _check_fields(tool: str, args) -> dict:
    fields = TOOL_FIELDS[tool]
    if not isinstance(args, dict):
        raise SafeBoxError("INVALID_ARGS", "arguments must be an object")
    if unknown := sorted(set(args) - set(fields)):
        raise SafeBoxError("INVALID_ARGS", f"unknown fields {unknown}; {tool} accepts {sorted(fields)}")
    for name, (kind, required) in fields.items():
        if name not in args:
            if required:
                raise SafeBoxError("INVALID_ARGS", f"missing field {name!r}")
        elif type(args[name]) is not kind:
            raise SafeBoxError("INVALID_ARGS", f"{name} must be of type {kind.__name__}")
    return args
