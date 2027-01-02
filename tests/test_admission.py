"""Exercise the handoff from a verified HTTPS delivery to the SQLite writer."""

import secrets
from contextlib import contextmanager
from datetime import timedelta

import pytest

from hookpraman.custody import DER, Store, certificate, derive, private_key, provision
from hookpraman.envelope import seal
from hookpraman.events import Rejected
from hookpraman.lab import COLLEGE, TECH
from hookpraman.pki import Authority, utc_now
from hookpraman.receiver import Receiver
from hookpraman.register import Register, Snapshot


@pytest.fixture
def incoming(tmp_path):
    data, offline = tmp_path / "state", tmp_path / "offline"
    master, admin = secrets.token_bytes(32), secrets.token_bytes(32)
    provision(data, offline, master, admin)
    store = Store(data)
    trust = store.trust()
    receiver = Receiver(
        COLLEGE.organisation,
        frozenset({(TECH.organisation, TECH.name, "L-07")}),
        private_key(data, "register", derive(master, "register")),
        certificate(data, "register"),
        trust,
        Register(data, persistent=True),
        store.trust_locked,
    )
    wires = {}
    for n in (40, 41, 42):
        signed = store.snapshot(n, derive(master, "desk"))
        wires[n] = seal(signed, receiver.college, receiver.cert, trust, utc_now())
    assert receiver.receive(wires[41]).delivery == "new"
    return receiver, wires, store, offline, admin


def _before_write(monkeypatch, register, action):
    """Place a deterministic change just before the writer acquires its lock."""
    original = register._transaction

    @contextmanager
    def wait(*, write=False):
        if write:
            action()
        with original(write=write) as db:
            yield db

    monkeypatch.setattr(register, "_transaction", wait)


def _unchanged(receiver):
    assert receiver.register.current(TECH.organisation, receiver.college, "L-07") == Snapshot(
        41, "available", 1
    )


@pytest.mark.parametrize("number", [41, 42])
@pytest.mark.parametrize("authority", ["issuer", "root"])
def test_revoked_while_waiting(incoming, monkeypatch, number, authority):
    """A revocation learned by another worker must stop a pending retry or new write."""
    receiver, wires, store, offline, admin = incoming
    ca = Authority(private_key(offline, authority, admin), certificate(offline, authority))
    revoked = certificate(store.data, "desk" if authority == "issuer" else "issuer")
    path = store.data / f"{authority}.crl"
    old = path.read_bytes()

    def publish():
        path.write_bytes(ca.crl(utc_now(), (revoked,), number=2).public_bytes(DER))
        Store(store.data).trust()

    _before_write(monkeypatch, receiver.register, publish)
    with pytest.raises(Rejected, match="^revoked_certificate$"):
        receiver.receive(wires[number])
    _unchanged(receiver)
    path.write_bytes(old)
    with pytest.raises(Rejected, match="^crl_rollback$"):
        store.trust()


def test_expired_while_waiting(incoming, monkeypatch):
    """Use the time after the lock wait even if all bytes on disk are unchanged."""
    receiver, wires, *_ = incoming
    later = utc_now() + timedelta(days=2)

    def advance_clock():
        monkeypatch.setattr("hookpraman.receiver.utc_now", lambda: later)
        monkeypatch.setattr("hookpraman.custody.utc_now", lambda: later)

    _before_write(monkeypatch, receiver.register, advance_clock)
    with pytest.raises(Rejected, match="^stale_crl$"):
        receiver.receive(wires[41])
    _unchanged(receiver)


@pytest.mark.parametrize("condition", ["revoked", "late", "missing_peer"])
def test_refusal_keeps_new_floor(incoming, condition):
    """Learning a new list inside admission survives refusal, including partial refresh."""
    receiver, wires, store, offline, admin = incoming
    path = store.data / "issuer.crl"
    ca = Authority(private_key(offline, "issuer", admin), certificate(offline, "issuer"))
    old = path.read_bytes()
    revoked = () if condition == "late" else (certificate(store.data, "desk"),)
    path.write_bytes(ca.crl(utc_now(), revoked, number=2).public_bytes(DER))
    peer = store.data / "root.crl"
    companion = peer.read_bytes()
    if condition == "missing_peer":
        peer.unlink()
    expected = {
        "revoked": "revoked_certificate",
        "late": "stale_sequence",
        "missing_peer": "missing_or_invalid_crl",
    }
    with pytest.raises(Rejected, match=f"^{expected[condition]}$"):
        receiver.receive(wires[40 if condition == "late" else 41])
    _unchanged(receiver)
    peer.write_bytes(companion)
    path.write_bytes(old)
    with pytest.raises(Rejected, match="^crl_rollback$"):
        receiver.receive(wires[42])
    _unchanged(receiver)
