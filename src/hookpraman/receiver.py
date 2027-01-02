"""Policy boundary shared by the in-process demo and the FastAPI transport."""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .envelope import fingerprint, unseal
from .events import Rejected, RepairEvent
from .pki import Identity, Role, Trust, utc_now
from .register import Receipt, Register


@dataclass(frozen=True)
class Receiver:
    college: str
    # Independent local allow-list of (provider, technician, asset).
    grants: frozenset[tuple[str, str, str]]
    key: X25519PrivateKey
    cert: x509.Certificate
    trust: Trust
    register: Register
    refresh: Callable[[sqlite3.Connection], Trust] | None = None

    def receive(self, wire: bytes) -> Receipt:
        # Discard malformed or unauthenticated ciphertext before taking a writer lock.
        signed = unseal(wire, self.key, self.cert)

        def verify(db: sqlite3.Connection) -> tuple[RepairEvent, bytes, bytes]:
            if self.register.persistent and self.refresh is None:
                raise Rejected("missing_trust_refresh")
            trust = self.refresh(db) if self.refresh else self.trust
            now = utc_now()
            public = trust.check(self.cert, Identity(Role.RECEIVER, self.college, "register"), now)
            if public != self.key.public_key():
                raise Rejected("wrong_recipient")
            event = signed.verify(trust, now)
            if event.college != self.college:
                raise Rejected("wrong_college")
            if (event.provider, event.technician, event.asset) not in self.grants:
                raise Rejected("not_authorised")
            return event, signed.raw, fingerprint(signed.cert)

        return self.register.admit(verify)
