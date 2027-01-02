"""Independent processes, certificate-pinned connections and restart recovery."""

import multiprocessing
import secrets
from pathlib import Path

import httpx
import pytest

from hookpraman.custody import DER, certificate, private_key, provision
from hookpraman.pki import Authority, utc_now
from hookpraman.register import Snapshot
from hookpraman.services import _client, restart_demo, services


def test_lost_reply_after_restart(tmp_path: Path):
    """The same stored snapshot earns a retry receipt and never restores 41."""
    rows = restart_demo(tmp_path)
    assert "reply lost" in rows[0]
    assert "retry" in rows[3] and "current=42" in rows[3] and "writes=2" in rows[3]
    assert "rejected" in rows[4]


def test_live_revocation_and_service_separation(tmp_path: Path):
    """Refresh trust before every read of a cached result. A wrong TLS role fails closed."""
    master, admin = secrets.token_bytes(32), secrets.token_bytes(32)
    data, offline = tmp_path / "data", tmp_path / "offline"
    provision(data, offline, master, admin)
    with services(data, master) as pair:
        assert pair.pids[0] != pair.pids[1]
        with _client(data, "desk") as client:
            assert client.post(pair.desk + "/demo/41").status_code == 403
            with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                client.get(pair.register + "/health")
        assert pair.send(41).json()["delivery"] == "new"
        ca = Authority(private_key(offline, "issuer", admin), certificate(offline, "issuer"))
        original = (data / "issuer.crl").read_bytes()
        changed = ca.crl(utc_now(), (certificate(data, "desk"),), number=2)
        (data / "issuer.crl").write_bytes(changed.public_bytes(DER))
        assert pair.send(41).status_code == 409
        (data / "issuer.crl").write_bytes(original)
        assert pair.send(42).status_code == 409
        assert pair.state() == Snapshot(41, "available", 1)


def test_partial_crl_refresh_blocks_retry_and_new_write(tmp_path: Path):
    """A valid issuer revocation must stick even if its companion CRL is unavailable."""
    master, admin = secrets.token_bytes(32), secrets.token_bytes(32)
    data, offline = tmp_path / "online", tmp_path / "offline"
    provision(data, offline, master, admin)
    root = Authority(private_key(offline, "root", admin), certificate(offline, "root"))
    root_path, issuer_path = data / "root.crl", data / "issuer.crl"
    original, companion = root_path.read_bytes(), issuer_path.read_bytes()
    updated = root.crl(utc_now(), (certificate(data, "issuer"),), number=2).public_bytes(DER)
    with services(data, master) as pair:
        assert pair.send(41).json()["delivery"] == "new"
        expected = Snapshot(41, "available", 1)
        issuer_path.unlink()
        root_path.write_bytes(updated)
        assert pair.send(41).status_code == 409
        assert pair.state() == expected
        issuer_path.write_bytes(companion)
        root_path.write_bytes(original)
        assert pair.send(42).status_code == 409
        assert pair.state() == expected
        root_path.write_bytes(updated)
        assert pair.send(42).status_code == 409
        assert pair.state() == expected


def test_supervisor_error_stops_workers(tmp_path: Path):
    """An exception in the caller still closes both control pipes and joins both workers."""
    master = secrets.token_bytes(32)
    data = tmp_path / "online"
    provision(data, tmp_path / "offline", master, secrets.token_bytes(32))
    with pytest.raises(RuntimeError, match="^stop rehearsal$"), services(data, master) as pair:
        assert pair.send(41).json()["delivery"] == "new"
        raise RuntimeError("stop rehearsal")
    assert set(pair.pids).isdisjoint(p.pid for p in multiprocessing.active_children())
    assert pair.state() == Snapshot(41, "available", 1)


def test_only_one_reply_is_lost(tmp_path):
    """A lost acknowledgement cannot disable every later delivery by the same desk."""
    data, master = tmp_path / "state", secrets.token_bytes(32)
    provision(data, tmp_path / "ca", master, secrets.token_bytes(32))
    with services(data, master, lose_reply=True) as pair:
        assert pair.send(41).status_code == 502
        assert pair.state() == Snapshot(41, "available", 1)
        assert pair.send(42).status_code == 200
        assert pair.send(41).json()["delivery"] == "retry"
        assert pair.state() == Snapshot(42, "out_of_service", 2)
