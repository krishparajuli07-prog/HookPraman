"""Repeatable local experiments. Fail the command if an assertion is violated."""

from dataclasses import asdict, dataclass, replace
from functools import partial
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory

from .events import Rejected
from .fixtures import example
from .https_lab import https_demo, https_steps
from .lab import TECH, Lab, enrol
from .observations import Delivery, Rejection
from .pki import Authority, utc_now
from .register import Register, Snapshot
from .services import recovery_steps, restart_demo


def _expect(ok: bool, reason: str) -> None:
    if not ok:
        raise RuntimeError(reason)


def delivery_steps(folder: Path) -> list[Delivery]:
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
        rows.append(Delivery(receipt.sequence, receipt.delivery, current))
    return rows


def demo(folder: Path) -> list[str]:
    return [row.line() for row in delivery_steps(folder)]


def rejection_checks(folder: Path) -> list[Rejection]:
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
        current = trial.state()
        _expect(actual == expected and current == before, f"{name} failed: {actual}")
        rows.append(Rejection(name, expected, actual, current))
    return rows


def attacks(folder: Path) -> list[str]:
    rows = ["Control accepted | L-07 available | sequence 41 | writes 1"]
    for check in rejection_checks(folder):
        state = check.register
        rows.append(
            f"PASS  {check.name:25} expected={check.expected} "
            f"actual={check.reason} unchanged=yes  current={state.sequence} "
            f"{state.status} writes={state.count}"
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
    _expect(len(trials) == 6 and len({row.order for row in trials}) == 6, "missing order")
    for row in trials:
        a, b, c = row.order
        writes = 1 + (b > a) + (c > max(a, b))
        _expect(
            (row.baseline, row.baseline_writes, row.protected, row.protected_writes)
            == (c, 3, 42, writes),
            "unexpected order or write count",
        )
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


def run(name: str, only: str = "both") -> list[str]:
    with TemporaryDirectory(prefix="hookpraman-") as folder:
        return {
            "demo": demo,
            "attacks": attacks,
            "orders": evaluation,
            "https-demo": https_demo,
            "restart-demo": partial(restart_demo, only=only),
        }[name](Path(folder))


def observations(name: str, only: str = "both") -> list[dict]:
    """Export only the measured demo fields. Never serialise a service or signed event."""
    with TemporaryDirectory(prefix="hookpraman-") as folder:
        experiment, count = {
            "demo": (delivery_steps, 3),
            "https-demo": (https_steps, 3),
            "restart-demo": (partial(recovery_steps, only=only), 6),
            "attacks": (rejection_checks, 8),
            "orders": (orders, 6),
        }[name]
        rows = experiment(Path(folder))
        _expect(len(rows) == count, "incomplete demonstration")
        return [asdict(row) for row in rows]
