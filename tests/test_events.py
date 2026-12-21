"""Contract tests for the signed bytes."""

import pytest

from hookpraman.events import Rejected, RepairEvent
from hookpraman.fixtures import example


def test_round_trip() -> None:
    """A complete UTF-8 snapshot survives encoding and hides notes in repr."""
    event = example(41).model_copy(update={"notes": "नमस्ते"})
    assert RepairEvent.parse(event.encode()) == event
    assert event.notes not in repr(event)


@pytest.mark.parametrize("value", ["true", '"41"', "41.0", "0", "-1", str(2**63)])
def test_invalid_sequence(value: str) -> None:
    """A sequence has exactly one type and fits a positive SQLite integer."""
    data = example(41).encode().replace(b'"sequence":41', b'"sequence":' + value.encode())
    with pytest.raises(Rejected, match="^invalid_event$"):
        RepairEvent.parse(data)


@pytest.mark.parametrize(
    "data",
    [
        b"{}",
        b"null",
        b"[]" * 5000,
        b"[" * 4000,
        b"\xff",
        example(41).encode().replace(b"available", b"missing"),
        example(41).encode().replace(b"L-07", b"../L-07"),
        example(41).encode().replace(b"d529acf6", b"invalid"),
        example(41).encode()[:-1] + b',"extra":true}',
        example(41).encode()[:-1] + b',"status":"out_of_service"}',
    ],
)
def test_invalid_document(data: bytes) -> None:
    """Missing, oversized, malformed, ambiguous and unknown fields fail closed."""
    with pytest.raises(Rejected, match="^invalid_event$"):
        RepairEvent.parse(data)
