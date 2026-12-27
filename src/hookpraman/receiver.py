"""Policy boundary shared by the in-process demo and the FastAPI transport."""

from collections.abc import Callable
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .envelope import fingerprint, unseal
from .events import Rejected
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
    refresh: Callable[[], Trust] | None = None

    def receive(self, wire: bytes) -> Receipt:
        # Use the receiver's clock for all trust checks, including on retries.
        now = utc_now()
        trust = self.refresh() if self.refresh else self.trust
        public = trust.check(self.cert, Identity(Role.RECEIVER, self.college, "register"), now)
        if public != self.key.public_key():
            raise Rejected("wrong_recipient")
        signed = unseal(wire, self.key, self.cert)
        event = signed.verify(trust, now)
        if event.college != self.college:
            raise Rejected("wrong_college")
        if (event.provider, event.technician, event.asset) not in self.grants:
            raise Rejected("not_authorised")
        return self.register._record_verified(signed.raw, fingerprint(signed.cert))
