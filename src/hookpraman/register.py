"""SQLite state machine behind the trusted receiver. No network access here."""

import hashlib
import hmac
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .events import Rejected, RepairEvent

_SCHEMA = """
CREATE TABLE IF NOT EXISTS accepted (
    provider TEXT NOT NULL,
    college TEXT NOT NULL,
    asset TEXT NOT NULL,
    event_id TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    status TEXT NOT NULL,
    digest BLOB NOT NULL,
    signer BLOB NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome = 'accepted'),
    PRIMARY KEY (provider, college, event_id),
    UNIQUE (provider, college, asset, sequence)
)
"""


@dataclass(frozen=True)
class Snapshot:
    sequence: int
    status: str
    count: int


@dataclass(frozen=True)
class Receipt:
    event_id: str
    sequence: int
    outcome: str
    delivery: Literal["new", "retry"]


class Register:
    """Each accepted row is a snapshot. The largest per-asset sequence is current."""

    def __init__(self, path: Path) -> None:
        self.path = path
        with closing(sqlite3.connect(path)) as db:
            db.execute(_SCHEMA)

    def current(self, provider: str, college: str, asset: str) -> Snapshot | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """SELECT sequence, status, count(*) OVER ()
                FROM accepted WHERE provider=? AND college=? AND asset=?
                ORDER BY sequence DESC LIMIT 1""",
                (provider, college, asset),
            ).fetchone()
        return Snapshot(*row) if row else None

    def _record_verified(self, raw: bytes, signer_fingerprint: bytes) -> Receipt:
        """Called only after trust, signature and asset permission checks."""
        event = RepairEvent.parse(raw)
        digest = hashlib.sha256(raw).digest()
        scope = (event.provider, event.college)
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            # Take the writer lock before either read. A parallel copy must re-check.
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute(
                """SELECT digest, outcome FROM accepted
                WHERE provider=? AND college=? AND event_id=?""",
                (*scope, event.event_id),
            ).fetchone()
            if previous:
                if not hmac.compare_digest(previous[0], digest):
                    raise Rejected("id_conflict")
                return Receipt(event.event_id, event.sequence, previous[1], "retry")

            latest = db.execute(
                """SELECT max(sequence) FROM accepted
                WHERE provider=? AND college=? AND asset=?""",
                (*scope, event.asset),
            ).fetchone()[0]
            if latest is not None and event.sequence <= latest:
                raise Rejected("stale_sequence")

            db.execute(
                """INSERT INTO accepted
                (provider, college, asset, event_id, sequence, status, digest, signer, outcome)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted')""",
                (
                    *scope,
                    event.asset,
                    event.event_id,
                    event.sequence,
                    event.status,
                    digest,
                    signer_fingerprint,
                ),
            )
        return Receipt(event.event_id, event.sequence, "accepted", "new")
