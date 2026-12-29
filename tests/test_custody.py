"""Disk-backed keys, signed outbox and persistent revocation checks."""

import secrets
import stat
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from hookpraman.custody import (
    DER,
    ROLES,
    Store,
    certificate,
    derive,
    private_key,
    provision,
    unlock,
)
from hookpraman.events import Rejected
from hookpraman.fixtures import example
from hookpraman.lab import TECH
from hookpraman.pki import Authority, utc_now


@pytest.fixture
def saved(tmp_path):
    master, admin = secrets.token_bytes(32), secrets.token_bytes(32)
    data, offline = tmp_path / "online", tmp_path / "offline"
    provision(data, offline, master, admin)
    return data, offline, master, admin


def test_custody(saved):
    """Two encrypted CA keys remain separate. Services cannot open each other's keys."""
    data, offline, master, admin = saved
    assert {p.name for p in offline.glob("*.key")} == {"root.key", "issuer.key"}
    assert not (data / "issuer.key").exists() and not (data / "root.key").exists()
    for folder in (data, offline):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        for file in folder.glob("*.key"):
            assert stat.S_IMODE(file.stat().st_mode) == 0o600
            assert file.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
            with pytest.raises(TypeError):
                load_pem_private_key(file.read_bytes(), None)
    for role, who in ROLES.items():
        key = private_key(data, role, derive(master, role))
        assert key.public_key() == Store(data).trust().check(
            certificate(data, role), who, utc_now()
        )
    with pytest.raises(ValueError):
        private_key(data, "desk", derive(master, "register"))
    with pytest.raises(ValueError):
        private_key(offline, "root", master)
    with pytest.raises(FileExistsError):
        provision(data, offline, master, admin)


def test_permissions_and_symlinks(saved):
    data, _, master, _ = saved
    path = data / "desk.key"
    path.chmod(0o644)
    with pytest.raises(PermissionError):
        private_key(data, "desk", derive(master, "desk"))
    path.chmod(0o600)
    path.rename(data / "other.key")
    path.symlink_to("other.key")
    with pytest.raises(PermissionError):
        private_key(data, "desk", derive(master, "desk"))


def test_separation(tmp_path: Path):
    with pytest.raises(ValueError):
        provision(
            tmp_path / "online",
            tmp_path / "online" / "ca",
            secrets.token_bytes(32),
            secrets.token_bytes(32),
        )
    with pytest.raises(ValueError):
        unlock("short", secrets.token_bytes(16))


def test_outbox(saved):
    data, offline, master, _ = saved
    secret = derive(master, "desk")
    signed = Store(data).snapshot(41, secret)
    offline.rename(offline.with_name("disconnected"))
    assert Store(data).snapshot(41, secret) == signed
    file = data / "41.sealed"
    assert example(41).notes.encode() not in file.read_bytes()
    for bad in (
        b"truncated",
        (data / "42.sealed").read_bytes(),
        file.read_bytes()[:-1] + bytes([file.read_bytes()[-1] ^ 1]),
    ):
        file.write_bytes(bad)
        with pytest.raises(Rejected, match="invalid_outbox"):
            Store(data).snapshot(41, secret)


@pytest.mark.parametrize("name", ["root", "issuer"])
def test_floor_survives_restart_even_when_revoked(saved, name):
    """A higher signed list takes effect before checking a now-revoked leaf or issuer."""
    data, offline, _, admin = saved
    ca = Authority(private_key(offline, name, admin), certificate(offline, name))
    path = data / f"{name}.crl"
    first = path.read_bytes()
    leaf = certificate(data, "desk")
    revoked = certificate(data, "issuer") if name == "root" else leaf
    path.write_bytes(ca.crl(utc_now(), (revoked,), number=2).public_bytes(DER))
    with pytest.raises(Rejected, match="revoked_certificate"):
        Store(data).trust().check(leaf, TECH, utc_now())
    for old in (first, ca.crl(utc_now(), number=2).public_bytes(DER)):
        path.write_bytes(old)
        with pytest.raises(Rejected, match="crl_rollback"):
            Store(data).trust()


def test_invalid_list_cannot_raise_floor(saved):
    data, offline, _, admin = saved
    ca = Authority(private_key(offline, "issuer", admin), certificate(offline, "issuer"))
    path = data / "issuer.crl"
    first = path.read_bytes()
    for invalid, reason in [
        (Authority.create(utc_now()).crl(utc_now(), number=99), "untrusted_crl"),
        (ca.crl(utc_now() - timedelta(days=2), number=99), "stale_crl"),
    ]:
        path.write_bytes(invalid.public_bytes(DER))
        with pytest.raises(Rejected, match=reason):
            Store(data).trust()
    path.unlink()
    with pytest.raises(Rejected, match="missing_or_invalid_crl"):
        Store(data).trust()
    path.write_bytes(first)
    Store(data).trust()
    (data / "versions.db").unlink()
    with pytest.raises(FileNotFoundError):
        Store(data).trust()


def test_wrong_key_usage(lab):
    """Same trusted name, role and key, but an unauthorised KeyUsage profile."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    from hookpraman.pki import _base, _usage

    now = utc_now()
    cert = (
        _base(TECH.name, lab.technician.key.public_key(), lab.issuer.cert, now, 30)
        .add_extension(x509.BasicConstraints(False, None), critical=True)
        .add_extension(_usage(agreement=True), critical=True)
        .add_extension(TECH.role.purpose, critical=False)
        .add_extension(TECH.san, critical=False)
        .sign(lab.issuer.key, hashes.SHA256())
    )
    with pytest.raises(Rejected, match="wrong_key_usage"):
        lab.receiver.trust.check(cert, TECH, now)


@pytest.mark.parametrize("name,peer", [("root", "issuer"), ("issuer", "root")])
@pytest.mark.parametrize("reason", ["missing_or_invalid_crl", "stale_crl", "crl_rollback"])
def test_new_revocation_survives_unusable_peer(saved, name, peer, reason):
    """An unavailable companion list must block use, but cannot erase a valid advance."""
    data, offline, _, admin = saved
    ca = Authority(private_key(offline, name, admin), certificate(offline, name))
    other = Authority(private_key(offline, peer, admin), certificate(offline, peer))
    path, companion = data / f"{name}.crl", data / f"{peer}.crl"
    old, good = path.read_bytes(), companion.read_bytes()
    revoked = certificate(data, "issuer" if name == "root" else "desk")
    new = ca.crl(utc_now(), (revoked,), number=2).public_bytes(DER)
    path.write_bytes(new)
    if reason == "missing_or_invalid_crl":
        companion.unlink()
    elif reason == "stale_crl":
        companion.write_bytes(other.crl(utc_now() - timedelta(days=2), number=9).public_bytes(DER))
    else:
        # A different signed list with the same number as the known companion.
        target = certificate(data, "issuer" if peer == "root" else "desk")
        companion.write_bytes(other.crl(utc_now(), (target,), number=1).public_bytes(DER))
    with pytest.raises(Rejected, match=f"^{reason}$"):
        Store(data).trust()

    # Restore the peer and reopen the store. The old pair can no longer authorise the desk.
    companion.write_bytes(good)
    path.write_bytes(old)
    with pytest.raises(Rejected, match="^crl_rollback$"):
        Store(data).trust()
    path.write_bytes(new)
    with pytest.raises(Rejected, match="^revoked_certificate$"):
        Store(data).trust().check(certificate(data, "desk"), TECH, utc_now())
