"""Local lab provisioning. Services receive only their own derived unlock secret."""

import base64
import os
import secrets
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .envelope import Signed, fingerprint
from .events import Rejected
from .fixtures import example
from .lab import COLLEGE, MANAGER, TECH, Signer
from .pki import CRL, Authority, Trust, utc_now, validate_crl

PEM = serialization.Encoding.PEM
DER = serialization.Encoding.DER
APP = b"HookPraman/lab/v1/"
ROLES = {"desk": TECH, "register": COLLEGE, "manager": MANAGER}


def unlock(password: str, salt: bytes) -> bytes:
    """Derive a master secret from a private terminal prompt."""
    if len(password) < 14 or len(salt) != 16:
        raise ValueError("invalid credentials or salt")
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password.encode())


def derive(master: bytes, purpose: str) -> bytes:
    if len(master) != 32:
        raise ValueError("expected a 32-byte secret")
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=APP + purpose.encode("ascii")
    ).derive(master)


def key_password(secret: bytes, name: str) -> bytes:
    return base64.urlsafe_b64encode(derive(secret, "pkcs8/" + name))


def _write(path: Path, content: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)


def _protected(path: Path, *, directory: bool = False) -> None:
    details = path.lstat()
    correct = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not correct(details.st_mode)
        or details.st_uid != os.getuid()
        or details.st_mode & 0o077
        or (not directory and details.st_nlink != 1)
    ):
        raise PermissionError("unsafe lab file or directory")


def _save(folder: Path, name: str, key, cert: x509.Certificate, secret: bytes) -> None:
    _write(folder / f"{name}.pem", cert.public_bytes(PEM))
    _write(
        folder / f"{name}.key",
        key.private_bytes(
            PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(key_password(secret, name)),
        ),
    )


def certificate(folder: Path, name: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate((folder / f"{name}.pem").read_bytes())


def private_key(folder: Path, name: str, secret: bytes):
    _protected(folder, directory=True)
    path = folder / f"{name}.key"
    _protected(path)
    key = serialization.load_pem_private_key(path.read_bytes(), key_password(secret, name))
    if key.public_key() != certificate(folder, name).public_key():
        raise Rejected("key_mismatch")
    return key


def provision(data: Path, offline: Path, master: bytes, admin: bytes) -> None:
    """Create new trees exclusively. Never place CA private keys under the service path."""
    a, b = data.resolve(), offline.resolve()
    if a.is_relative_to(b) or b.is_relative_to(a) or secrets.compare_digest(master, admin):
        raise ValueError("separate runtime and offline custody required")
    if data.exists() or offline.exists():
        raise FileExistsError("choose two new directories")
    offline.mkdir(mode=0o700)
    data.mkdir(mode=0o700)
    now = utc_now()
    root = Authority.create(now)
    issuer = Authority.create(now, root)
    for name, ca in (("root", root), ("issuer", issuer)):
        _save(offline, name, ca.key, ca.cert, admin)
        _write(data / f"{name}.pem", ca.cert.public_bytes(PEM))
        _write(data / f"{name}.crl", ca.crl(now).public_bytes(DER))
    for role, who in ROLES.items():
        secret = derive(master, role)
        key = (
            x25519.X25519PrivateKey.generate()
            if who == COLLEGE
            else ed25519.Ed25519PrivateKey.generate()
        )
        cert = issuer.issue(who, key.public_key(), now)
        _save(data, role, key, cert, secret)
        if role != "manager":
            tls = ec.generate_private_key(ec.SECP256R1())
            tls_cert = issuer.loopback_tls(tls.public_key(), now)
            _save(data, role + "-tls", tls, tls_cert, secret)
            _write(
                data / f"{role}-chain.pem",
                tls_cert.public_bytes(PEM) + issuer.cert.public_bytes(PEM),
            )
        if role == "desk":
            # Store exactly the signed bytes. No plaintext note or signature file.
            signer = Signer(key, cert)
            for n in (40, 41, 42):
                nonce = secrets.token_bytes(12)
                cipher = AESGCM(derive(secret, "outbox"))
                body = cipher.encrypt(nonce, signer.sign(example(n))._pack(), APP + str(n).encode())
                _write(data / f"{n}.sealed", nonce + body)
    _write(data / "versions.db", b"")
    with closing(sqlite3.connect(data / "versions.db")) as db, db:
        db.execute("CREATE TABLE versions(ca BLOB PRIMARY KEY, number TEXT, digest BLOB)")
        for ca in (root, issuer):
            db.execute("INSERT INTO versions VALUES (?, '-1', NULL)", (fingerprint(ca.cert),))
    _write(data / "register.db", b"")
    store = Store(data)
    trust = store.trust()
    for role, who in ROLES.items():
        trust.check(certificate(data, role), who, now)


@dataclass(frozen=True)
class Store:
    data: Path

    def _observe(self, db: sqlite3.Connection, name: str, ca: x509.Certificate) -> CRL:
        """Advance one pinned CA only after authenticating its complete list."""
        try:
            crl = x509.load_der_x509_crl((self.data / f"{name}.crl").read_bytes())
            current = validate_crl(ca, crl, utc_now())
        except Rejected:
            raise
        except (OSError, ValueError, x509.DuplicateExtension, UnsupportedAlgorithm):
            raise Rejected("missing_or_invalid_crl") from None

        pin = fingerprint(ca)
        prior = db.execute("SELECT number,digest FROM versions WHERE ca=?", (pin,)).fetchone()
        if prior is None:
            raise Rejected("unknown_authority")
        number, digest = int(prior[0]), crl.fingerprint(hashes.SHA256())
        if current < number or (current == number and prior[1] != digest):
            raise Rejected("crl_rollback")
        if current > number:
            db.execute(
                "UPDATE versions SET number=?,digest=? WHERE ca=?",
                (str(current), digest, pin),
            )
        return crl

    def trust(self) -> Trust:
        """Remember each valid advance, but require both lists to return trust."""
        _protected(self.data, directory=True)
        path = self.data / "versions.db"
        _protected(path)
        root = certificate(self.data, "root")
        issuer = certificate(self.data, "issuer")
        issuer.verify_directly_issued_by(root)
        lists = {}
        failure = None
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for name, ca in (("root", root), ("issuer", issuer)):
                try:
                    lists[name] = self._observe(db, name, ca)
                except Rejected as exc:
                    # Finish checking the other CA. Raising here would roll back its floor.
                    failure = failure or exc
        if failure is not None:
            raise failure
        return Trust(root, issuer, lists["root"], lists["issuer"])

    def snapshot(self, number: int, secret: bytes) -> Signed:
        if number not in (40, 41, 42):
            raise Rejected("unknown_snapshot")
        body = (self.data / f"{number}.sealed").read_bytes()
        try:
            raw = AESGCM(derive(secret, "outbox")).decrypt(
                body[:12], body[12:], APP + str(number).encode()
            )
        except (InvalidTag, ValueError):
            raise Rejected("invalid_outbox") from None
        signed = Signed._unpack(raw)
        if signed.cert != certificate(self.data, "desk") or signed.raw != example(number).encode():
            raise Rejected("unexpected_snapshot")
        signed.verify(self.trust(), utc_now())
        return signed
