import itertools
import sqlite3

import pytest

from safebox import ledger as L
from safebox.errors import SafeBoxError


@pytest.fixture
def db(tmp_path):
    ledger = L.Ledger(tmp_path / "l.sqlite3")
    ledger.create_task("t", "/w", "local", {}, 5, 60)
    yield ledger
    ledger.close()


def path_to(state):
    """Shortest legal route from CREATED."""
    queue = [[L.CREATED]]
    while queue:
        route = queue.pop(0)
        if route[-1] == state:
            return route[1:]
        queue += [route + [n] for n in sorted(L.TRANSITIONS[route[-1]]) if n not in route]
    raise AssertionError(state)


def test_required_states_exist():
    assert {
        "CREATED",
        "RUNNING",
        "VERIFYING",
        "AWAITING_APPROVAL",
        "COMMITTED",
        "ROLLED_BACK",
        "FAILED",
        "CANCELLED",
        "EXPIRED",
        "RECOVERY_REQUIRED",
    } <= set(L.STATES)
    assert {"COMMITTED", "ROLLED_BACK", "FAILED", "CANCELLED", "EXPIRED"} == L.TERMINAL


def test_every_state_pair_follows_the_table(db):
    for number, (source, target) in enumerate(itertools.product(L.STATES, L.STATES)):
        task = f"p{number}"
        db.create_task(task, "/w", "local", {}, 5, 60)
        for state in path_to(source):
            db.transition(task, state)
        if target in L.TRANSITIONS[source]:
            db.transition(task, target)
            assert db.get_task(task)["state"] == target
        else:
            with pytest.raises(SafeBoxError) as err:
                db.transition(task, target)
            assert err.value.code == "ILLEGAL_TRANSITION"
            assert db.get_task(task)["state"] == source


def test_commit_is_only_reachable_through_approval_or_recovery():
    assert [s for s in L.STATES if L.COMMITTING in L.TRANSITIONS[s]] == [L.AWAITING_APPROVAL]
    assert {s for s in L.STATES if L.COMMITTED in L.TRANSITIONS[s]} == {L.COMMITTING, L.RECOVERY_REQUIRED}


def test_unknown_state_and_task(db):
    with pytest.raises(SafeBoxError, match="unknown state"):
        db.transition("t", "DONE")
    with pytest.raises(SafeBoxError) as err:
        db.get_task("nope")
    assert err.value.code == "TASK_NOT_FOUND"


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM events",
        "UPDATE events SET ok=1",
        "DELETE FROM snapshots",
        "UPDATE snapshots SET kind='x'",
        "DELETE FROM verifications",
        "UPDATE verifications SET verdict='PASS'",
        "DELETE FROM tasks",
    ],
)
def test_history_is_append_only(db, sql):
    db.save_snapshot("t", "k", "h", {})
    db.transition("t", L.RUNNING)
    db.transition("t", L.VERIFYING)
    db.finish_verification("t", "h", "FAIL", {})
    with pytest.raises(sqlite3.IntegrityError):
        db.db.execute(sql)


def test_failed_transaction_leaves_nothing(db):
    before = db.events("t")
    with pytest.raises(RuntimeError), db.tx():
        db._insert_event("t", "x")
        raise RuntimeError
    assert db.events("t") == before


def test_wal_mode_and_dense_sequence_across_connections(db):
    assert db.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    other = L.Ledger(db.path)
    for i in range(10):
        (db if i % 2 else other).append_event("t", "note")
    other.close()
    assert [e["seq"] for e in db.events("t")] == list(range(1, 12))


def test_budget_is_spent_before_the_work(db):
    for _ in range(5):
        db.begin_call("t", "x", {})
    with pytest.raises(SafeBoxError) as err:
        db.begin_call("t", "x", {})
    assert err.value.code == "BUDGET_EXHAUSTED"


def test_replay_detects_a_forged_state(db):
    db.db.execute("UPDATE tasks SET state='COMMITTED'")
    record = L.replay(db, "t")
    assert not record["consistent"] and "differs" in record["problems"][0]
