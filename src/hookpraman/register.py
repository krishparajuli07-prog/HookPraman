"""SQLite state machine behind the trusted receiver. No network access here."""

import hashlib
import hmac
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .events import Rejected, RepairEvent
from .storage import paired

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

    def __init__(self, path: Path, *, persistent: bool = False) -> None:
        self.path = path
        self.persistent = persistent
        if not persistent:
            # Standalone experiments own a single disposable database.
            with closing(sqlite3.connect(path)) as db:
                self.create_schema(db)

    @staticmethod
    def create_schema(db: sqlite3.Connection) -> None:
        db.execute(_SCHEMA)

    @contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        if self.persistent:
            with paired(self.path, write=write) as db:
                yield db
        else:
            mode = "rw" if write else "ro"
            uri = self.path.resolve().as_uri() + "?mode=" + mode
            with closing(sqlite3.connect(uri, uri=True)) as db, db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db

    def current(self, provider: str, college: str, asset: str) -> Snapshot | None:
        with self._transaction() as db:
            row = db.execute(
                """SELECT sequence, status, count(*) OVER ()
                FROM accepted WHERE provider=? AND college=? AND asset=?
                ORDER BY sequence DESC LIMIT 1""",
                (provider, college, asset),
            ).fetchone()
        return Snapshot(*row) if row else None

    def admit(
        self, verify: Callable[[sqlite3.Connection], tuple[RepairEvent, bytes, bytes]]
    ) -> Receipt:
        """Take the writer lock before the trust decision, even for a saved receipt."""
        with self._transaction(write=True) as db:
            try:
                event, raw, signer = verify(db)
                return self._record_verified(db, event, raw, signer)
            except Rejected as exc:
                # All policy refusals precede the INSERT. Keep any authenticated CRL
                # advances. Storage exceptions must propagate and roll everything back.
                failure = exc
        raise failure

    @staticmethod
    def _record_verified(
        db: sqlite3.Connection, event: RepairEvent, raw: bytes, signer_fingerprint: bytes
    ) -> Receipt:
        digest = hashlib.sha256(raw).digest()
        scope = (event.provider, event.college)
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
