"""Lab wire format. All primitives come from cryptography."""

import hmac
import secrets
import struct
from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .events import MAX_EVENT_BYTES, Rejected, RepairEvent
from .pki import Identity, Role, Trust

_ROUTE = b"HookPraman/v1 POST /webhooks/repairs\x00"
_SIGN = b"HookPraman/v1 signed repair\x00"
_HEADER = struct.Struct("!4s32s32s12s")
_SIGNATURE_SIZE = 64
_MAX_CERT = 4096
MAX_WIRE = _HEADER.size + 2 + _MAX_CERT + _SIGNATURE_SIZE + MAX_EVENT_BYTES + 16


def fingerprint(cert: x509.Certificate) -> bytes:
    return cert.fingerprint(hashes.SHA256())


@dataclass(frozen=True)
class Signed:
    cert: x509.Certificate
    signature: bytes = field(repr=False)
    raw: bytes = field(repr=False)

    @classmethod
    def create(
        cls, event: RepairEvent, key: ed25519.Ed25519PrivateKey, cert: x509.Certificate
    ) -> "Signed":
        if key.public_key() != cert.public_key():
            raise ValueError("signing_key_mismatch")
        raw = event.encode()
        # Binding the certificate prevents substituting a second cert for this key.
        return cls(cert, key.sign(_SIGN + fingerprint(cert) + raw), raw)

    def verify(self, trust: Trust, now: datetime) -> RepairEvent:
        event = RepairEvent.parse(self.raw)
        expected = Identity(Role.TECHNICIAN, event.provider, event.technician)
        key = trust.check(self.cert, expected, now)
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise Rejected("wrong_key_type")
        try:
            key.verify(self.signature, _SIGN + fingerprint(self.cert) + self.raw)
        except InvalidSignature:
            raise Rejected("invalid_signature") from None
        return event

    def _pack(self) -> bytes:
        der = self.cert.public_bytes(serialization.Encoding.DER)
        if len(der) > _MAX_CERT or len(self.signature) != _SIGNATURE_SIZE:
            raise Rejected("invalid_artifact")
        return len(der).to_bytes(2) + der + self.signature + self.raw

    @classmethod
    def _unpack(cls, payload: bytes) -> "Signed":
        size = int.from_bytes(payload[:2])
        end = size + 2
        if not 0 < size <= _MAX_CERT or len(payload) <= end + _SIGNATURE_SIZE:
            raise Rejected("invalid_artifact")
        try:
            cert = x509.load_der_x509_certificate(payload[2:end])
        except (ValueError, UnsupportedAlgorithm):
            raise Rejected("invalid_certificate") from None
        return cls(cert, payload[end : end + _SIGNATURE_SIZE], payload[end + _SIGNATURE_SIZE :])


def _cipher(shared: bytes, header: bytes) -> AESGCM:
    # A fresh ephemeral key per delivery and a separate context for this protocol.
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_ROUTE + header).derive(
        shared
    )
    return AESGCM(derived)


def seal(
    signed: Signed, college: str, cert: x509.Certificate, trust: Trust, now: datetime
) -> bytes:
    """Validate the configured college identity before encrypting any data."""
    public = trust.check(cert, Identity(Role.RECEIVER, college, "register"), now)
    if not isinstance(public, x25519.X25519PublicKey):
        raise Rejected("wrong_key_type")
    ephemeral = x25519.X25519PrivateKey.generate()
    nonce = secrets.token_bytes(12)
    header = _HEADER.pack(
        b"HPR1", fingerprint(cert), ephemeral.public_key().public_bytes_raw(), nonce
    )
    cipher = _cipher(ephemeral.exchange(public), header)
    return header + cipher.encrypt(nonce, signed._pack(), _ROUTE + header)


def unseal(wire: bytes, key: x25519.X25519PrivateKey, cert: x509.Certificate) -> Signed:
    """Authenticate the outer message before parsing the signed inner artifact."""
    if not _HEADER.size + 16 < len(wire) <= MAX_WIRE:
        raise Rejected("invalid_envelope")
    header = wire[: _HEADER.size]
    version, target, ephemeral, nonce = _HEADER.unpack(header)
    if version != b"HPR1":
        raise Rejected("invalid_envelope")
    if not hmac.compare_digest(target, fingerprint(cert)):
        raise Rejected("wrong_recipient")
    try:
        shared = key.exchange(x25519.X25519PublicKey.from_public_bytes(ephemeral))
        cipher = _cipher(shared, header)
        data = cipher.decrypt(nonce, wire[_HEADER.size :], _ROUTE + header)
    except (ValueError, InvalidTag):
        raise Rejected("invalid_encryption") from None
    return Signed._unpack(data)
