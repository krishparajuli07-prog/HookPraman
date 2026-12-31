"""Small, public-safe observations shared by terminal and release demonstrations."""

from dataclasses import dataclass

from .register import Snapshot


@dataclass(frozen=True)
class Delivery:
    sent: int | None
    decision: str
    register: Snapshot

    def line(self) -> str:
        sent = self.sent if self.sent is not None else "—"
        state = self.register
        return (
            f"{sent}  {self.decision:18}  L-07  {state.status:14}  "
            f"current={state.sequence}  writes={state.count}"
        )


@dataclass(frozen=True)
class Rejection:
    name: str
    expected: str
    reason: str
    register: Snapshot
