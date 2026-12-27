"""A closed two-tier X.509 profile for the local repair lab."""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import (
    Criticality,
    ExtensionPolicy,
    PolicyBuilder,
    Store,
    VerificationError,
)

from .events import Rejected

type CaKey = ec.EllipticCurvePrivateKey
type Public = ed25519.Ed25519PublicKey | x25519.X25519PublicKey
type CRL = x509.CertificateRevocationList

# Private, UUID-based EKUs separate application roles from general TLS purposes.
_OID = "2.25.227256470609895231343966531619514017765"


class Role(StrEnum):
    TECHNICIAN = "technician"
    MANAGER = "manager"
    RECEIVER = "receiver"

    @property
    def purpose(self) -> x509.ExtendedKeyUsage:
        suffix = {Role.TECHNICIAN: 1, Role.MANAGER: 2, Role.RECEIVER: 3}[self]
        return x509.ExtendedKeyUsage([x509.ObjectIdentifier(f"{_OID}.{suffix}")])


@dataclass(frozen=True)
class Identity:
    role: Role
    organisation: str
    name: str

    @property
    def san(self) -> x509.SubjectAlternativeName:
        uri = f"urn:hookpraman:v1:{self.role}:{self.organisation}:{self.name}"
        return x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)])


def _usage(*, ca: bool = False, agreement: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not (ca or agreement),
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=agreement,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


def _identifier(public: Public | ec.EllipticCurvePublicKey) -> bytes:
    der = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).digest()


def _base(
    name: str,
    public: Public | ec.EllipticCurvePublicKey,
    issuer: x509.Certificate | None,
    now: datetime,
    days: int,
) -> x509.CertificateBuilder:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    kid = _identifier(public)
    akid = (
        issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        if issuer
        else kid
    )
    return (
        x509.CertificateBuilder()
        .serial_number(x509.random_serial_number())
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(public)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier(kid), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier(akid, None, None), critical=False)
    )


@dataclass(frozen=True)
class Authority:
    """Issuer-side material for the lab. Never passed to a receiver."""

    key: CaKey
    cert: x509.Certificate

    @classmethod
    def create(cls, now: datetime, parent: "Authority | None" = None) -> "Authority":
        # P-256/SHA-256 signs CA objects. The leaf keys have independent purposes.
        key = ec.generate_private_key(ec.SECP256R1())
        name = "HookPraman Issuer" if parent else "HookPraman Lab Root"
        cert = (
            _base(
                name,
                key.public_key(),
                parent.cert if parent else None,
                now,
                365 if parent else 3650,
            )
            .add_extension(x509.BasicConstraints(True, 0 if parent else 1), critical=True)
            .add_extension(_usage(ca=True), critical=True)
            .sign(parent.key if parent else key, hashes.SHA256())
        )
        return cls(key, cert)

    def issue(self, who: Identity, public: Public, now: datetime) -> x509.Certificate:
        """The lab administrator supplies an independently enrolled identity."""
        agreement = who.role == Role.RECEIVER
        expected = x25519.X25519PublicKey if agreement else ed25519.Ed25519PublicKey
        if not isinstance(public, expected):
            raise ValueError("wrong_key_type")
        return (
            _base(who.name, public, self.cert, now, 30)
            .add_extension(x509.BasicConstraints(False, None), critical=True)
            .add_extension(_usage(agreement=agreement), critical=True)
            .add_extension(who.role.purpose, critical=False)
            .add_extension(who.san, critical=False)
            .sign(self.key, hashes.SHA256())
        )

    def loopback_tls(self, public: ec.EllipticCurvePublicKey, now: datetime) -> x509.Certificate:
        """Issue a distinct server-auth-only leaf for an ephemeral HTTPS test."""
        return (
            _base("loopback", public, self.cert, now, 1)
            .add_extension(x509.BasicConstraints(False, None), critical=True)
            .add_extension(_usage(), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )

    def crl(
        self, now: datetime, revoked: tuple[x509.Certificate, ...] = (), *, number: int = 1
    ) -> CRL:
        """Publish a complete, signed list of compromised certificates for this issuer."""
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self.cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=1))
            .add_extension(x509.CRLNumber(number), critical=False)
        )
        for cert in revoked:
            cert.verify_directly_issued_by(self.cert)
            entry = (
                x509.RevokedCertificateBuilder()
                .serial_number(cert.serial_number)
                .revocation_date(now)
                .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
                .build()
            )
            builder = builder.add_revoked_certificate(entry)
        return builder.sign(self.key, hashes.SHA256())


def validate_crl(ca: x509.Certificate, crl: CRL | None, now: datetime) -> int:
    if crl is None:
        raise Rejected("missing_crl")
    if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
        raise Rejected("untrusted_crl")
    if crl.next_update_utc is None or not crl.last_update_utc <= now < crl.next_update_utc:
        raise Rejected("stale_crl")
    if any(ext.critical for ext in crl.extensions):
        raise Rejected("unsupported_crl")
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        raise Rejected("missing_crl_number") from None


def _check_crl(
    ca: x509.Certificate, cert: x509.Certificate, crl: CRL | None, now: datetime
) -> None:
    validate_crl(ca, crl, now)
    if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
        raise Rejected("revoked_certificate")


@dataclass(frozen=True)
class Trust:
    """Locally provisioned public material. Never take a root from a webhook."""

    root: x509.Certificate
    issuer: x509.Certificate
    root_crl: CRL | None
    issuer_crl: CRL | None

    def check(self, leaf: x509.Certificate, expected: Identity, now: datetime) -> Public:
        for cert in (leaf, self.issuer, self.root):
            if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
                raise Rejected("certificate_time")

        # Keep Web PKI CA checks. Our app EKU and URI replace the TLS client profile.
        required = (
            ExtensionPolicy.permit_all()
            .require_present(x509.BasicConstraints, Criticality.CRITICAL, None)
            .require_present(x509.KeyUsage, Criticality.CRITICAL, None)
            .require_present(x509.ExtendedKeyUsage, Criticality.NON_CRITICAL, None)
            .require_present(x509.SubjectAlternativeName, Criticality.NON_CRITICAL, None)
        )
        verifier = (
            PolicyBuilder()
            .store(Store([self.root]))
            .time(now)
            .max_chain_depth(1)
            .extension_policies(ca_policy=ExtensionPolicy.webpki_defaults_ca(), ee_policy=required)
            .build_client_verifier()
        )
        try:
            chain = verifier.verify(leaf, [self.issuer]).chain
            if chain != [leaf, self.issuer, self.root]:
                raise Rejected("untrusted_chain")
            for cert, depth in ((self.root, 1), (self.issuer, 0)):
                extensions = cert.extensions
                constraints = extensions.get_extension_for_class(x509.BasicConstraints).value
                usage = extensions.get_extension_for_class(x509.KeyUsage).value
                if constraints != x509.BasicConstraints(True, depth) or usage != _usage(ca=True):
                    raise Rejected("invalid_ca")
            _check_crl(self.root, self.issuer, self.root_crl, now)
            _check_crl(self.issuer, leaf, self.issuer_crl, now)
            ext = leaf.extensions
            if ext.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise Rejected("invalid_leaf")
            if ext.get_extension_for_class(x509.ExtendedKeyUsage).value != expected.role.purpose:
                raise Rejected("wrong_role")
            agreement = expected.role == Role.RECEIVER
            if ext.get_extension_for_class(x509.KeyUsage).value != _usage(agreement=agreement):
                raise Rejected("wrong_key_usage")
            if ext.get_extension_for_class(x509.SubjectAlternativeName).value != expected.san:
                raise Rejected("identity_mismatch")
            key = leaf.public_key()
            expected_key = x25519.X25519PublicKey if agreement else ed25519.Ed25519PublicKey
            if not isinstance(key, expected_key):
                raise Rejected("wrong_key_type")
            return key
        except (
            VerificationError,
            x509.ExtensionNotFound,
            x509.DuplicateExtension,
            x509.UnsupportedGeneralNameType,
            UnsupportedAlgorithm,
        ) as exc:
            raise Rejected("untrusted_chain") from exc


def utc_now() -> datetime:
    return datetime.now(UTC)
