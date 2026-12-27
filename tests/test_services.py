"""Independent processes, certificate-pinned connections and restart recovery."""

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
