"""Recovery requires the register and remembered revocations to agree."""

import asyncio
import secrets
import sqlite3
from contextlib import closing

import httpx
import pytest

from hookpraman.console import console_app
from hookpraman.custody import DER, Store, certificate, private_key, provision
from hookpraman.events import Rejected
from hookpraman.lab import TECH
from hookpraman.pki import Authority, utc_now
from hookpraman.register import Snapshot
from hookpraman.services import services


@pytest.fixture
def saved(tmp_path):
    data, ca = tmp_path / "state ?#1", tmp_path / "offline"
    master, admin = secrets.token_bytes(32), secrets.token_bytes(32)
    provision(data, ca, master, admin)
    return data, ca, master, admin


def test_restart_requires_current_register(saved):
    """An old but valid copy or an empty file must never reopen the asset at 41."""
    data, _, master, _ = saved
    path = data / "register.db"
    with services(data, master) as pair:
        assert pair.send(41).json()["delivery"] == "new"
        earlier = path.read_bytes()
        assert pair.send(42).json()["delivery"] == "new"
    current = path.read_bytes()
    for damaged in (earlier, b""):
        path.write_bytes(damaged)
        with pytest.raises(sqlite3.DatabaseError), services(data, master):
            pytest.fail("started services with incomplete history")
        assert path.read_bytes() == damaged
    path.write_bytes(current)
    with services(data, master) as recovered:
        assert recovered.send(41).json()["delivery"] == "retry"
        assert recovered.state() == Snapshot(42, "out_of_service", 2)


def test_earlier_versions_cannot_undo_revocation(saved):
    """Restoring the old CRL and its database still leaves a newer register checkpoint."""
    data, ca, _, admin = saved
    versions, issuer = data / "versions.db", data / "issuer.crl"
    before, old = versions.read_bytes(), issuer.read_bytes()
    authority = Authority(private_key(ca, "issuer", admin), certificate(ca, "issuer"))
    leaf = certificate(data, "desk")
    issuer.write_bytes(authority.crl(utc_now(), (leaf,), number=2).public_bytes(DER))
    with pytest.raises(Rejected, match="revoked_certificate"):
        Store(data).trust().check(leaf, TECH, utc_now())
    latest = versions.read_bytes()
    issuer.write_bytes(old)
    versions.write_bytes(before)
    with pytest.raises(sqlite3.DatabaseError):
        Store(data).trust()
    versions.write_bytes(latest)
    with pytest.raises(Rejected, match="crl_rollback"):
        Store(data).trust()


async def _read(pair, codes):
    transport = httpx.ASGITransport(app=console_app(pair, codes))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
        return await client.get(
            "/api/state", headers={"Authorization": "Bearer " + codes["manager"]}
        )


def test_live_register_loss(saved):
    """No implicit file creation or stale manager history during a storage outage."""
    data, _, master, _ = saved
    path = data / "register.db"
    backup = data / "saved.db"
    codes = {role: secrets.token_urlsafe(24) for role in ("desk", "manager")}
    with services(data, master) as pair:
        for n in (41, 42):
            assert pair.send(n).json()["delivery"] == "new"
        path.rename(backup)
        with pytest.raises(FileNotFoundError):
            pair.state()
        assert pair.send(41).status_code == 503
        unavailable = asyncio.run(_read(pair, codes))
        assert unavailable.status_code == 503
        assert unavailable.json() == {"detail": "register unavailable"}
        assert not path.exists()
        backup.rename(path)
        assert pair.send(41).json()["delivery"] == "retry"
        assert [row["sequence"] for row in asyncio.run(_read(pair, codes)).json()["entries"]] == [
            42,
            41,
        ]


def test_checkpoint_failure_rolls_back_receipt(saved):
    """Abort the second checkpoint update. Neither file may advance on its own."""
    data, _, master, _ = saved
    with services(data, master) as pair, closing(sqlite3.connect(data / "versions.db")) as db:
        assert pair.send(41).json()["delivery"] == "new"
        db.execute("""CREATE TRIGGER stop BEFORE UPDATE ON checkpoint
                      BEGIN SELECT RAISE(ABORT, 'stop'); END""")
        assert pair.send(42).status_code == 502
        assert pair.state() == Snapshot(41, "available", 1)
        db.execute("DROP TRIGGER stop")
        assert pair.send(42).json()["delivery"] == "new"
        assert pair.state() == Snapshot(42, "out_of_service", 2)


@pytest.mark.parametrize("filename", ["register.db", "versions.db"])
def test_unsafe_storage_refused(saved, filename):
    """Reject a permissive file, a second hard link and a symlink on either side."""
    data, _, _, _ = saved
    path = data / filename
    path.chmod(0o644)
    with pytest.raises(PermissionError):
        Store(data).trust()
    path.chmod(0o600)
    other = data / "other.db"
    other.hardlink_to(path)
    with pytest.raises(PermissionError):
        Store(data).trust()
    path.unlink()
    path.symlink_to(other)
    with pytest.raises(PermissionError):
        Store(data).trust()


@pytest.mark.parametrize("filename", ["register.db", "versions.db"])
def test_journal_mode_and_missing_checkpoint(saved, filename):
    """An unsupported journal or lost marker is never implicitly repaired."""
    data, _, _, _ = saved
    path = data / filename
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=wal").fetchone() == ("wal",)
    with pytest.raises(sqlite3.DatabaseError, match="journal mode"):
        Store(data).trust()
    with closing(sqlite3.connect(path)) as db, db:
        assert db.execute("PRAGMA journal_mode=delete").fetchone() == ("delete",)
        db.execute("DELETE FROM checkpoint")
    with pytest.raises(sqlite3.DatabaseError, match="checkpoint"):
        Store(data).trust()


def test_parallel_retry_and_read_only_history(saved):
    """Two simultaneous HTTPS requests share one receipt. Reading cannot mutate either file."""
    from concurrent.futures import ThreadPoolExecutor

    from hookpraman.storage import paired

    data, _, master, _ = saved
    with services(data, master) as pair, ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(pair.send, [41, 41]))
        assert sorted(result.json()["delivery"] for result in results) == ["new", "retry"]
        assert pair.state() == Snapshot(41, "available", 1)
        paths = [data / name for name in ("register.db", "versions.db")]
        before = [path.read_bytes() for path in paths]
        with paired(data) as db:
            for table in ("main.accepted", "policy.versions"):
                with pytest.raises(sqlite3.OperationalError, match="readonly"):
                    db.execute(f"DELETE FROM {table}")
        assert pair.send(41).json()["delivery"] == "retry"
        assert pair.send(40).status_code == 409
        assert [path.read_bytes() for path in paths] == before
