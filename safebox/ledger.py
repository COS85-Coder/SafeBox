"""SQLite ledger: the only source of truth for task state and audit history.

Files on disk (baseline copy, candidate tree) hold content only. Their expected
hashes live here, so a changed file is detected rather than trusted.
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from .errors import SafeBoxError

CREATED = "CREATED"
RUNNING = "RUNNING"
VERIFYING = "VERIFYING"
AWAITING_APPROVAL = "AWAITING_APPROVAL"
COMMITTING = "COMMITTING"  # short-lived: host files are being written
COMMITTED = "COMMITTED"
ROLLED_BACK = "ROLLED_BACK"
FAILED = "FAILED"
CANCELLED = "CANCELLED"
EXPIRED = "EXPIRED"
RECOVERY_REQUIRED = "RECOVERY_REQUIRED"

TRANSITIONS: dict[str, frozenset[str]] = {
    CREATED: frozenset({RUNNING, FAILED, CANCELLED, EXPIRED}),
    RUNNING: frozenset({VERIFYING, ROLLED_BACK, FAILED, CANCELLED, EXPIRED, RECOVERY_REQUIRED}),
    VERIFYING: frozenset({AWAITING_APPROVAL, RUNNING, FAILED, RECOVERY_REQUIRED}),
    AWAITING_APPROVAL: frozenset({COMMITTING, RUNNING, ROLLED_BACK, CANCELLED, EXPIRED}),
    # Back to AWAITING_APPROVAL only after every host write has been undone.
    COMMITTING: frozenset({COMMITTED, AWAITING_APPROVAL, RECOVERY_REQUIRED}),
    RECOVERY_REQUIRED: frozenset({RUNNING, COMMITTED, ROLLED_BACK, CANCELLED, FAILED}),
    COMMITTED: frozenset(),
    ROLLED_BACK: frozenset(),
    FAILED: frozenset(),
    CANCELLED: frozenset(),
    EXPIRED: frozenset(),
}
STATES = tuple(TRANSITIONS)
TERMINAL = frozenset(s for s, nxt in TRANSITIONS.items() if not nxt)

_TABLES = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    workspace TEXT NOT NULL,
    adapter TEXT NOT NULL,
    config_json TEXT NOT NULL,
    step_budget INTEGER NOT NULL,
    steps_used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    task_id TEXT NOT NULL REFERENCES tasks(id),
    seq INTEGER NOT NULL,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    tool_name TEXT,
    args_json TEXT,
    result_json TEXT,
    duration_ms REAL,
    ok INTEGER,
    error_code TEXT,
    ref_seq INTEGER,
    PRIMARY KEY (task_id, seq)
);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    tree_hash TEXT NOT NULL,
    manifest_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(id),
    ts REAL NOT NULL,
    tree_hash TEXT NOT NULL,
    verdict TEXT NOT NULL,
    report_json TEXT NOT NULL
);
"""


def _append_only_triggers() -> str:
    out = []
    for table in ("events", "snapshots", "verifications"):
        for action in ("UPDATE", "DELETE"):
            out.append(
                f"CREATE TRIGGER IF NOT EXISTS {table}_no_{action.lower()} BEFORE {action} ON {table} "
                f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;"
            )
    out.append(
        "CREATE TRIGGER IF NOT EXISTS tasks_no_delete BEFORE DELETE ON tasks "
        "BEGIN SELECT RAISE(ABORT, 'tasks cannot be deleted'); END;"
    )
    return "\n".join(out)


def _dump(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class Ledger:
    def __init__(self, path: Path | str, read_only: bool = False):
        self.path = Path(path)
        if read_only:
            if not self.path.is_file():
                raise SafeBoxError("LEDGER_NOT_FOUND", f"no ledger at {self.path}")
            self.db = sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=15
            )
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.path, isolation_level=None, timeout=15)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.executescript(_TABLES + _append_only_triggers())
        self.db.row_factory = sqlite3.Row

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def tx(self):
        """Explicit write transaction. BEGIN IMMEDIATE takes the write lock up front."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    # -- tasks ---------------------------------------------------------------

    def create_task(self, task_id, workspace, adapter, config, step_budget, ttl_seconds) -> None:
        now = time.time()
        with self.tx():
            self.db.execute(
                "INSERT INTO tasks (id, state, created_at, updated_at, expires_at, workspace, adapter,"
                " config_json, step_budget) VALUES (?,?,?,?,?,?,?,?,?)",
                (task_id, CREATED, now, now, now + ttl_seconds, str(workspace), adapter, _dump(config), step_budget),
            )
            self._insert_event(task_id, "state", args={"from": None, "to": CREATED, "reason": "task created"}, ok=True)

    def get_task(self, task_id: str) -> dict:
        row = self.db.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise SafeBoxError("TASK_NOT_FOUND", f"no task {task_id!r}")
        task = dict(row)
        task["config"] = json.loads(task.pop("config_json"))
        task["remaining_steps"] = max(0, task["step_budget"] - task["steps_used"])
        return task

    def list_tasks(self) -> list[dict]:
        rows = self.db.execute("SELECT id FROM tasks ORDER BY created_at, id").fetchall()
        return [self.get_task(r["id"]) for r in rows]

    def transition(self, task_id: str, to: str, reason: str = "", data=None) -> None:
        with self.tx():
            self._transition(task_id, to, reason, data)

    def _transition(self, task_id, to, reason, data=None) -> None:
        current = self.get_task(task_id)["state"]
        if to not in TRANSITIONS:
            raise SafeBoxError("ILLEGAL_TRANSITION", f"unknown state {to!r}")
        if to not in TRANSITIONS[current]:
            raise SafeBoxError("ILLEGAL_TRANSITION", f"{current} -> {to} is not allowed")
        self.db.execute("UPDATE tasks SET state=?, updated_at=? WHERE id=?", (to, time.time(), task_id))
        self._insert_event(task_id, "state", args={"from": current, "to": to, "reason": reason}, result=data, ok=True)

    # -- events --------------------------------------------------------------

    def _insert_event(
        self, task_id, kind, tool=None, args=None, result=None, duration_ms=None, ok=None, error_code=None, ref_seq=None
    ) -> int:
        seq = self.db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE task_id=?", (task_id,)).fetchone()[0]
        self.db.execute(
            "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                task_id,
                seq,
                time.time(),
                kind,
                tool,
                None if args is None else _dump(args),
                None if result is None else _dump(result),
                duration_ms,
                None if ok is None else int(ok),
                error_code,
                ref_seq,
            ),
        )
        return seq

    def append_event(self, task_id, kind, **fields) -> int:
        with self.tx():
            return self._insert_event(task_id, kind, **fields)

    def begin_call(self, task_id: str, tool: str, args_digest: dict) -> int:
        """Spend one step and write the intent *before* any side effect happens."""
        with self.tx():
            task = self.get_task(task_id)
            if task["remaining_steps"] <= 0:
                raise SafeBoxError(
                    "BUDGET_EXHAUSTED",
                    f"step budget of {task['step_budget']} is used up; stop and hand over to the human",
                )
            self.db.execute("UPDATE tasks SET steps_used=steps_used+1, updated_at=? WHERE id=?", (time.time(), task_id))
            return self._insert_event(task_id, "intent", tool=tool, args=args_digest)

    def open_entry(self, task_id: str, kind: str) -> dict | None:
        """Latest event of this kind that no later event refers to (work begun, never finished)."""
        row = self.db.execute(
            "SELECT * FROM events e WHERE task_id=? AND kind=? AND NOT EXISTS"
            " (SELECT 1 FROM events f WHERE f.task_id=e.task_id AND f.ref_seq=e.seq)"
            " ORDER BY seq DESC LIMIT 1",
            (task_id, kind),
        ).fetchone()
        return None if row is None else self._decode(row)

    @staticmethod
    def _decode(row) -> dict:
        event = dict(row)
        for column, key in (("args_json", "args"), ("result_json", "result")):
            raw = event.pop(column)
            event[key] = None if raw is None else json.loads(raw)
        event["ok"] = None if event["ok"] is None else bool(event["ok"])
        return event

    def events(self, task_id: str) -> list[dict]:
        rows = self.db.execute("SELECT * FROM events WHERE task_id=? ORDER BY seq", (task_id,)).fetchall()
        return [self._decode(r) for r in rows]

    # -- snapshots and verification ------------------------------------------

    def save_snapshot(self, task_id, kind, tree_hash, manifest) -> None:
        with self.tx():
            self.db.execute(
                "INSERT INTO snapshots (task_id, ts, kind, tree_hash, manifest_json) VALUES (?,?,?,?,?)",
                (task_id, time.time(), kind, tree_hash, _dump(manifest)),
            )
            self._insert_event(task_id, "snapshot", args={"kind": kind}, result={"tree_hash": tree_hash}, ok=True)

    def get_snapshot(self, task_id, kind) -> dict | None:
        row = self.db.execute(
            "SELECT * FROM snapshots WHERE task_id=? AND kind=? ORDER BY id DESC LIMIT 1", (task_id, kind)
        ).fetchone()
        if row is None:
            return None
        return {"tree_hash": row["tree_hash"], "manifest": json.loads(row["manifest_json"])}

    def finish_verification(self, task_id, tree_hash, verdict, report) -> None:
        """Store the verdict and move the state in one transaction."""
        with self.tx():
            self.db.execute(
                "INSERT INTO verifications (task_id, ts, tree_hash, verdict, report_json) VALUES (?,?,?,?,?)",
                (task_id, time.time(), tree_hash, verdict, _dump(report)),
            )
            self._insert_event(
                task_id,
                "verification",
                args={"tree_hash": tree_hash},
                result={"verdict": verdict, "report": report},
                ok=verdict == "PASS",
                error_code=None if verdict == "PASS" else "VERIFICATION_" + verdict,
            )
            self._transition(task_id, AWAITING_APPROVAL if verdict == "PASS" else RUNNING, f"verification {verdict}")

    def latest_verification(self, task_id) -> dict | None:
        row = self.db.execute(
            "SELECT * FROM verifications WHERE task_id=? ORDER BY id DESC LIMIT 1", (task_id,)
        ).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["report"] = json.loads(out.pop("report_json"))
        return out


def replay(ledger: Ledger, task_id: str) -> dict:
    """Rebuild the timeline from recorded rows only: no model, network, sandbox or subprocess."""
    task = ledger.get_task(task_id)
    events = ledger.events(task_id)
    state, problems = None, []
    for expected, event in enumerate(events, 1):
        if event["seq"] != expected:
            problems.append(f"seq gap: expected {expected}, found {event['seq']}")
            break
        if event["kind"] == "state":
            step = event["args"]
            if step["from"] != state:
                problems.append(f"seq {event['seq']}: recorded from-state {step['from']}, replayed {state}")
            if state is not None and step["to"] not in TRANSITIONS[state]:
                problems.append(f"seq {event['seq']}: illegal transition {state} -> {step['to']}")
            state = step["to"]
    if state != task["state"]:
        problems.append(f"replayed state {state} differs from stored state {task['state']}")
    return {
        "task_id": task_id,
        "workspace": task["workspace"],
        "final_state": state,
        "consistent": not problems,
        "problems": problems,
        "events": events,
    }
