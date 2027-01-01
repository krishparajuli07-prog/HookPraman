"""Keep the register and revocation history at the same committed generation."""

import os
import secrets
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path


def protected(path: Path, *, directory: bool = False) -> None:
    details = path.lstat()
    correct = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not correct(details.st_mode)
        or details.st_uid != os.getuid()
        or details.st_mode & 0o077
        or (not directory and details.st_nlink != 1)
    ):
        raise PermissionError("unsafe lab file or directory")


def _checkpoint(db: sqlite3.Connection, schema: str) -> bytes:
    rows = db.execute(f"SELECT generation FROM {schema}.checkpoint").fetchall()
    if len(rows) != 1 or not isinstance(rows[0][0], bytes) or len(rows[0][0]) != 32:
        raise sqlite3.DatabaseError("missing or invalid checkpoint")
    return rows[0][0]


@contextmanager
def paired(
    data: Path, *, write: bool = False, initialise: bool = False
) -> Iterator[sqlite3.Connection]:
    """Use one SQLite transaction for both files. Never create a missing database."""
    protected(data, directory=True)
    mode = "rw" if write else "ro"

    def uri(name: str) -> str:
        path = data / name
        protected(path)
        return path.resolve().as_uri() + "?mode=" + mode

    with closing(sqlite3.connect(uri("register.db"), uri=True)) as db, db:
        db.execute("ATTACH DATABASE ? AS policy", (uri("versions.db"),))
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        # SQLite's multi-file commit needs disk databases and rollback journals.
        for schema in ("main", "policy"):
            if db.execute(f"PRAGMA {schema}.journal_mode").fetchone() != ("delete",):
                raise sqlite3.DatabaseError("unsupported lab journal mode")
        if initialise:
            for schema in ("main", "policy"):
                db.execute(f"CREATE TABLE {schema}.checkpoint (generation BLOB NOT NULL)")
        elif _checkpoint(db, "main") != _checkpoint(db, "policy"):
            raise sqlite3.DatabaseError("inconsistent lab databases")

        yield db
        # A retry, rejected delivery or unchanged trust check leaves the pair alone.
        if initialise or db.total_changes:
            marker = secrets.token_bytes(32)
            for schema in ("main", "policy"):
                sql = (
                    f"INSERT INTO {schema}.checkpoint VALUES (?)"
                    if initialise
                    else f"UPDATE {schema}.checkpoint SET generation=?"
                )
                if db.execute(sql, (marker,)).rowcount != 1:
                    raise sqlite3.DatabaseError("checkpoint update failed")
