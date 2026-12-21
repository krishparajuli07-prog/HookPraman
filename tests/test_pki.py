"""Exercise application identity independently of the wire transport."""

from dataclasses import replace
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hookpraman.events import Rejected
from hookpraman.fixtures import example
from hookpraman.lab import COLLEGE, MANAGER, TECH, Lab, enrol
from hookpraman.pki import Authority, Trust, utc_now
from hookpraman.register import Snapshot


def test_trust_all_roles(lab: Lab) -> None:
    """The configured root authenticates all three correctly scoped leaf keys."""
    for who, actor in [(TECH, lab.technician), (MANAGER, lab.manager), (COLLEGE, lab.receiver)]:
        assert lab.receiver.trust.check(actor.cert, who, utc_now()) == actor.key.public_key()


def test_wrong_purpose(lab: Lab) -> None:
    """A signing certificate cannot be used as a recipient certificate."""
    with pytest.raises(Rejected, match="^wrong_role$"):
        lab.receiver.trust.check(lab.technician.cert, COLLEGE, utc_now())
    with pytest.raises(ValueError, match="^wrong_key_type$"):
        lab.issuer.issue(TECH, X25519PrivateKey.generate().public_key(), utc_now())


@pytest.mark.parametrize("days", [-31, 1])
def test_bad_certificate_time(lab: Lab, days: int) -> None:
    """Expired and future-dated signers are rejected at the verifier's clock."""
    then = utc_now() + timedelta(days=days)
    leaf = lab.issuer.issue(TECH, lab.technician.key.public_key(), then)
    with pytest.raises(Rejected, match="^certificate_time$"):
        lab.receiver.trust.check(leaf, TECH, utc_now())


@pytest.mark.parametrize("field", ["issuer_crl", "root_crl"])
def test_missing_crl(lab: Lab, field: str) -> None:
    """Both levels require revocation information before any write."""
    trust = replace(lab.receiver.trust, **{field: None})
    receiver = replace(lab.receiver, trust=trust)
    with pytest.raises(Rejected, match="^missing_crl$"):
        receiver.receive(lab.encrypt(lab.technician.sign(example(41))))
    assert lab.state() is None


def test_stale_and_future_crls(lab: Lab) -> None:
    """An old list or a list from the future cannot authorise an update."""
    for days in (-2, 1):
        crl = lab.issuer.crl(utc_now() + timedelta(days=days))
        trust = replace(lab.receiver.trust, issuer_crl=crl)
        with pytest.raises(Rejected, match="^stale_crl$"):
            trust.check(lab.technician.cert, TECH, utc_now())


def test_forged_list(lab: Lab) -> None:
    """A matching issuer name alone cannot authenticate a revocation list."""
    now = utc_now()
    fake = Authority.create(now, Authority.create(now))
    trust = replace(lab.receiver.trust, issuer_crl=fake.crl(now))
    with pytest.raises(Rejected, match="^untrusted_crl$"):
        trust.check(lab.technician.cert, TECH, now)


def test_revoked_intermediate() -> None:
    """Revoking an issuing CA removes trust in every leaf under it."""
    now = utc_now()
    root = Authority.create(now)
    ca = Authority.create(now, root)
    leaf = enrol(ca, TECH)
    trust = Trust(root.cert, ca.cert, root.crl(now, (ca.cert,)), ca.crl(now))
    with pytest.raises(Rejected, match="^revoked_certificate$"):
        trust.check(leaf.cert, TECH, now)


def test_rotation_and_revoked_retry(lab: Lab) -> None:
    """Check revocation before a cached result and continue the sequence with a new key."""
    prior = lab.technician.sign(example(41))
    lab.receiver.receive(lab.encrypt(prior))
    changed = lab.after_revocation()
    with pytest.raises(Rejected, match="^revoked_certificate$"):
        changed.receiver.receive(changed.encrypt(prior))
    assert changed.state() == Snapshot(41, "available", 1)
    replacement = enrol(changed.issuer, TECH)
    assert replacement.key.public_key() != lab.technician.key.public_key()
    changed.receiver.receive(changed.encrypt(replacement.sign(example(42))))
    assert changed.state() == Snapshot(42, "out_of_service", 2)
