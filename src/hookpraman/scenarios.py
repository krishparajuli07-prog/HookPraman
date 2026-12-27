"""Repeatable local experiments. Fail the command if an assertion is violated."""

from dataclasses import dataclass, replace
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory

from .events import Rejected
from .fixtures import example
from .https_lab import https_demo
from .lab import TECH, Lab, enrol
from .pki import Authority, utc_now
from .register import Register, Snapshot
from .services import restart_demo


def _expect(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def demo(folder: Path) -> list[str]:
    lab = Lab.fresh(folder / "demo.db")
    earlier = lab.technician.sign(example(41))
    later = lab.technician.sign(example(42))
    rows = []
    for signed, want, state in [
        (earlier, "new", Snapshot(41, "available", 1)),
        (later, "new", Snapshot(42, "out_of_service", 2)),
        (earlier, "retry", Snapshot(42, "out_of_service", 2)),
    ]:
        # Re-open the file and re-encrypt the original signed bytes on each attempt.
        db = Register(folder / "demo.db")
        lab = replace(lab, receiver=replace(lab.receiver, register=db))
        receipt = lab.receiver.receive(lab.encrypt(signed))
        current = lab.state()
        if current is None:
            raise RuntimeError("missing snapshot")
        _expect(receipt.delivery == want and current == state, "unexpected register state")
        rows.append(
            f"{receipt.sequence}  {receipt.delivery:5}  L-07  {current.status:14}  "
            f"current={current.sequence}  writes={current.count}"
        )
    return rows


def rejection_checks(folder: Path) -> list[dict[str, str]]:
    lab = Lab.fresh(folder / "attacks.db")
    lab.receiver.receive(lab.encrypt(lab.technician.sign(example(41))))
    before = lab.state()
    _expect(before == Snapshot(41, "available", 1), "control failed")
    good = lab.technician.sign(example(42))
    changed = replace(good, raw=good.raw.replace(b"out_of_service", b"available"))
    changed_sig = replace(good, signature=_flip(good.signature))
    other_root = Authority.create(utc_now())
    rogue = enrol(Authority.create(utc_now(), other_root), TECH)
    # Re-encrypt the two modified inner artifacts with a valid GCM tag.
    tests = [
        ("changed content", lab, lab.encrypt(changed), "invalid_signature"),
        ("changed signature", lab, lab.encrypt(changed_sig), "invalid_signature"),
        (
            "revoked before first use",
            lab.after_revocation(),
            lab.encrypt(good),
            "revoked_certificate",
        ),
        ("separate root", lab, lab.encrypt(rogue.sign(example(42))), "untrusted_chain"),
        ("impersonation", lab, lab.encrypt(lab.other.sign(example(42))), "identity_mismatch"),
        ("ciphertext corruption", lab, _flip(lab.encrypt(good)), "invalid_encryption"),
        ("read-only manager", lab, lab.encrypt(lab.manager.sign(example(42))), "wrong_role"),
        ("late unseen 40", lab, lab.encrypt(lab.technician.sign(example(40))), "stale_sequence"),
    ]
    rows = []
    for name, trial, wire, expected in tests:
        try:
            trial.receiver.receive(wire)
        except Rejected as exc:
            actual = str(exc)
        else:
            actual = "accepted"
        _expect(actual == expected and trial.state() == before, f"{name} failed: {actual}")
        rows.append({"name": name, "expected": expected, "reason": actual})
    return rows


def attacks(folder: Path) -> list[str]:
    rows = ["Control accepted | L-07 available | sequence 41 | writes 1"]
    for check in rejection_checks(folder):
        rows.append(
            f"PASS  {check['name']:25} expected={check['expected']} "
            f"actual={check['reason']} unchanged=yes"
        )
    return rows


def _flip(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


@dataclass(frozen=True)
class Trial:
    order: tuple[int, ...]
    baseline: int
    baseline_writes: int
    protected: int
    protected_writes: int


def orders(folder: Path) -> list[Trial]:
    """Compare a simulated ID-only policy with the verified SQLite receiver."""
    trials = []
    for i, order in enumerate(permutations((40, 41, 42))):
        lab = Lab.fresh(folder / f"order-{i}.db")
        seen = set()
        last = 0
        for number in order:
            event = example(number)
            wire = lab.encrypt(lab.technician.sign(event))
            try:
                lab.receiver.receive(wire)
            except Rejected as exc:
                if str(exc) != "stale_sequence":
                    raise
            # All three inputs were authenticated. This baseline only tracks IDs.
            if event.event_id not in seen:
                seen.add(event.event_id)
                last = event.sequence
        state = lab.state()
        if state is None:
            raise RuntimeError("missing snapshot")
        trials.append(Trial(order, last, len(seen), state.sequence, state.count))
    return trials


def evaluation(folder: Path) -> list[str]:
    results = orders(folder)
    rows = ["Arrival order  | IDs only (final/writes) | IDs + sequence (final/writes)"]
    for row in results:
        order = " ".join(map(str, row.order))
        rows.append(
            f"{order:14} | {row.baseline}/{row.baseline_writes:<20} | "
            f"{row.protected}/{row.protected_writes}"
        )
    first = sum(r.baseline == 42 for r in results)
    second = sum(r.protected == 42 for r in results)
    rows.append(f"Correct final state | IDs only {first}/6 | IDs + sequence {second}/6")
    _expect(first == 2 and second == 6, "unexpected order results")
    return rows


def run(name: str) -> list[str]:
    with TemporaryDirectory(prefix="hookpraman-") as folder:
        return {
            "demo": demo,
            "attacks": attacks,
            "orders": evaluation,
            "https-demo": https_demo,
            "restart-demo": restart_demo,
        }[name](Path(folder))
