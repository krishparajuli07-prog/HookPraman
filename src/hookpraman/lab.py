"""Ephemeral fixture identities. Nothing from this module provisions a live service."""

from dataclasses import dataclass, replace
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .envelope import Signed, seal
from .events import RepairEvent
from .pki import Authority, Identity, Role, Trust, utc_now
from .receiver import Receiver
from .register import Register, Snapshot


@dataclass(frozen=True)
class Signer:
    key: Ed25519PrivateKey
    cert: x509.Certificate

    def sign(self, event: RepairEvent) -> Signed:
        return Signed.create(event, self.key, self.cert)


def enrol(issuer: Authority, who: Identity) -> Signer:
    key = Ed25519PrivateKey.generate()
    return Signer(key, issuer.issue(who, key.public_key(), utc_now()))


TECH = Identity(Role.TECHNICIAN, "repair-demo", "tech-01")
OTHER = Identity(Role.TECHNICIAN, "repair-demo", "tech-02")
MANAGER = Identity(Role.MANAGER, "college-demo", "manager-01")
COLLEGE = Identity(Role.RECEIVER, "college-demo", "register")


@dataclass(frozen=True)
class Lab:
    issuer: Authority
    technician: Signer
    other: Signer
    manager: Signer
    receiver: Receiver

    @classmethod
    def fresh(cls, path: Path) -> "Lab":
        now = utc_now()
        root = Authority.create(now)
        issuer = Authority.create(now, root)
        # Only the public root and its CRL survive fixture setup.
        trust = Trust(root.cert, issuer.cert, root.crl(now), issuer.crl(now))
        key = X25519PrivateKey.generate()
        cert = issuer.issue(COLLEGE, key.public_key(), now)
        grants = frozenset({(TECH.organisation, TECH.name, "L-07")})
        receiver = Receiver(COLLEGE.organisation, grants, key, cert, trust, Register(path))
        return cls(
            issuer, enrol(issuer, TECH), enrol(issuer, OTHER), enrol(issuer, MANAGER), receiver
        )

    def encrypt(self, signed: Signed) -> bytes:
        return seal(
            signed, self.receiver.college, self.receiver.cert, self.receiver.trust, utc_now()
        )

    def state(self) -> Snapshot | None:
        return self.receiver.register.current(TECH.organisation, COLLEGE.organisation, "L-07")

    def after_revocation(self) -> "Lab":
        updated = self.issuer.crl(utc_now(), (self.technician.cert,), number=2)
        trust = replace(self.receiver.trust, issuer_crl=updated)
        return replace(self, receiver=replace(self.receiver, trust=trust))
