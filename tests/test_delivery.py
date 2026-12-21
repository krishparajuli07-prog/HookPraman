"""Each refusal has an expected reason and must leave no new accepted row."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hookpraman.api import create_app
from hookpraman.envelope import MAX_WIRE, seal, unseal
from hookpraman.events import Rejected
from hookpraman.fixtures import example
from hookpraman.lab import TECH, Lab
from hookpraman.pki import Authority, utc_now
from hookpraman.register import Snapshot
from hookpraman.scenarios import attacks, demo, orders


def test_demonstration(tmp_path: Path) -> None:
    """The re-encrypted retry returns the old receipt without reversing sequence 42."""
    assert "current=42  writes=2" in demo(tmp_path)[-1]


def test_adversarial_scenarios(tmp_path: Path) -> None:
    """Five mandatory experiments and three other failures reject at the intended layer."""
    rows = attacks(tmp_path)
    assert len(rows) == 9
    assert all("unchanged=yes" in line for line in rows[1:])


def test_all_orders(tmp_path: Path) -> None:
    """For all six orders, the greatest authorised sequence wins with minimal writes."""
    trials = orders(tmp_path)
    assert len({r.order for r in trials}) == 6
    assert sum(r.baseline == 42 for r in trials) == 2
    assert all(r.protected == 42 for r in trials)
    assert [r.protected_writes for r in trials] == [3, 2, 2, 2, 1, 1]


def test_encryption_and_wrong_key(lab: Lab) -> None:
    """Only the enrolled recipient key opens the artifact and every sealing is fresh."""
    signed = lab.technician.sign(example(41))
    wire = lab.encrypt(signed)
    assert wire != lab.encrypt(signed)
    assert example(41).notes.encode() not in wire
    assert unseal(wire, lab.receiver.key, lab.receiver.cert) == signed
    with pytest.raises(Rejected, match="^invalid_encryption$"):
        unseal(wire, X25519PrivateKey.generate(), lab.receiver.cert)


@pytest.mark.parametrize(
    "position,reason",
    [
        (0, "invalid_envelope"),
        (5, "wrong_recipient"),
        (38, "invalid_encryption"),
        (75, "invalid_encryption"),
        (-1, "invalid_encryption"),
    ],
)
def test_altered_envelope(lab: Lab, position: int, reason: str) -> None:
    """Version, recipient, ephemeral key, nonce and tag modifications all fail closed."""
    wire = bytearray(lab.encrypt(lab.technician.sign(example(41))))
    wire[position] ^= 1
    with pytest.raises(Rejected, match=f"^{reason}$"):
        lab.receiver.receive(bytes(wire))
    assert lab.state() is None


def test_recipient_validation(lab: Lab) -> None:
    """Sender refuses an unexpected destination or untrusted receiver before encryption."""
    signed = lab.technician.sign(example(41))
    with pytest.raises(Rejected, match="^identity_mismatch$"):
        seal(signed, "different", lab.receiver.cert, lab.receiver.trust, utc_now())
    alien = replace(lab.receiver.trust, root=Authority.create(utc_now()).cert)
    with pytest.raises(Rejected, match="^untrusted_chain$"):
        seal(signed, "college-demo", lab.receiver.cert, alien, utc_now())


def test_exact_signed_bytes(lab: Lab) -> None:
    """Even valid JSON whitespace changes are detected after successful decryption."""
    signed = lab.technician.sign(example(41))
    wire = lab.encrypt(replace(signed, raw=b" " + signed.raw))
    with pytest.raises(Rejected, match="^invalid_signature$"):
        lab.receiver.receive(wire)
    assert lab.state() is None


def test_certificate_binding(lab: Lab) -> None:
    """Even reissuing the same public key cannot silently replace the signing cert."""
    signed = lab.technician.sign(example(41))
    cert = lab.issuer.issue(TECH, lab.technician.key.public_key(), utc_now())
    with pytest.raises(Rejected, match="^invalid_signature$"):
        lab.receiver.receive(lab.encrypt(replace(signed, cert=cert)))
    assert lab.state() is None


def test_wrong_college_or_grant(lab: Lab) -> None:
    """A valid signer may only update authorised assets at the intended college."""
    for update, signer, reason in [
        ({"college": "elsewhere"}, lab.technician, "wrong_college"),
        ({"asset": "L-08"}, lab.technician, "not_authorised"),
        ({"technician": "tech-02"}, lab.other, "not_authorised"),
    ]:
        wire = lab.encrypt(signer.sign(example(41).model_copy(update=update)))
        with pytest.raises(Rejected, match=f"^{reason}$"):
            lab.receiver.receive(wire)
        assert lab.state() is None


def test_parallel_delivery(lab: Lab) -> None:
    """Two independently encrypted copies yield one write and one retry receipt."""
    signed = lab.technician.sign(example(41))
    with ThreadPoolExecutor(max_workers=2) as pool:
        receipts = list(pool.map(lab.receiver.receive, [lab.encrypt(signed), lab.encrypt(signed)]))
    assert sorted(r.delivery for r in receipts) == ["new", "retry"]
    assert lab.state() == Snapshot(41, "available", 1)


def test_http_boundary(lab: Lab) -> None:
    """ASGI accepts binary envelopes, bounds input, and redacts internal failures."""

    async def exercise() -> None:
        transport = httpx.ASGITransport(app=create_app(lab.receiver))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/health")).status_code == 200
            route = "/webhooks/repairs"
            headers = {"Content-Type": "application/octet-stream"}
            wire = lab.encrypt(lab.technician.sign(example(41)))
            assert (await client.post(route, content=wire)).status_code == 415
            for blob, code in [(b"x" * (MAX_WIRE + 1), 413), (b"", 400), (wire[:-1], 400)]:
                res = await client.post(route, headers=headers, content=blob)
                assert res.status_code == code
                if code == 400:
                    assert res.json() == {"detail": "delivery rejected"}
                assert lab.state() is None
            for decision in ("new", "retry"):
                res = await client.post(route, headers=headers, content=wire)
                assert res.status_code == 200
                assert res.json()["delivery"] == decision
                assert example(41).notes not in res.text
            assert lab.state() == Snapshot(41, "available", 1)

    asyncio.run(exercise())
