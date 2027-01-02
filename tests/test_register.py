"""Storage tests isolate the transaction from certificate and network code."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest

from hookpraman.events import Rejected, RepairEvent
from hookpraman.fixtures import example
from hookpraman.register import Register, Snapshot

SCOPE = ("repair-demo", "college-demo", "L-07")
SIGNER = b"test-fingerprint"


def record(register: Register, event: RepairEvent):
    """Stand in for a successful verifier to exercise storage independently."""
    return register.admit(lambda _: (event, event.encode(), SIGNER))


def test_retry_across_restart(tmp_path: Path) -> None:
    """A lost reply cannot make an earlier available snapshot current again."""
    db = tmp_path / "test.db"
    register = Register(db)
    for n in (41, 42):
        assert record(register, example(n)).delivery == "new"
    restarted = Register(db)
    old = record(restarted, example(41))
    assert (old.delivery, old.outcome, old.sequence) == ("retry", "accepted", 41)
    assert restarted.current(*SCOPE) == Snapshot(42, "out_of_service", 2)


def test_no_double_write(tmp_path: Path) -> None:
    """Concurrent delivery of one authorised snapshot commits a single change."""
    register = Register(tmp_path / "test.db")
    ready = Barrier(2)

    def deliver(_: int) -> str:
        ready.wait(timeout=5)
        return record(register, example(41)).delivery

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(deliver, range(2))) == ["new", "retry"]
    assert register.current(*SCOPE) == Snapshot(41, "available", 1)


def test_conflicts_and_old_updates(tmp_path: Path) -> None:
    """A conflicting ID, a repeated sequence or an unseen older event writes nothing."""
    register = Register(tmp_path / "test.db")
    record(register, example(42))
    before = register.current(*SCOPE)
    for event, reason in (
        (example(42).model_copy(update={"sequence": 43}), "id_conflict"),
        (example(41).model_copy(update={"sequence": 42}), "stale_sequence"),
        (example(40), "stale_sequence"),
    ):
        with pytest.raises(Rejected, match=f"^{reason}$"):
            record(register, event)
        assert register.current(*SCOPE) == before


def test_forced_rollback(tmp_path: Path) -> None:
    """A database error cannot consume the ID or partially change the register."""
    db = tmp_path / "test.db"
    register = Register(db)
    record(register, example(41))
    with closing(sqlite3.connect(db)) as conn:
        conn.execute(
            """CREATE TRIGGER fail AFTER INSERT ON accepted
            BEGIN SELECT RAISE(ABORT,'simulated failure'); END"""
        )
        with pytest.raises(sqlite3.IntegrityError, match="simulated failure"):
            record(register, example(42))
        assert register.current(*SCOPE) == Snapshot(41, "available", 1)
        conn.execute("DROP TRIGGER fail")
    assert record(register, example(42)).delivery == "new"
