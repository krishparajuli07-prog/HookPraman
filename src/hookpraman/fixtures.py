"""Fictional snapshots with stable IDs so the delivery order is repeatable."""

from .events import RepairEvent, Status

STATES: dict[int, Status] = {40: "under_repair", 41: "available", 42: "out_of_service"}


def example(number: int) -> RepairEvent:
    return RepairEvent(
        event_id=f"d529acf6-4d99-4664-b241-{number:012d}",
        college="college-demo",
        provider="repair-demo",
        technician="tech-01",
        asset="L-07",
        sequence=number,
        status=STATES[number],
        notes="Fictional service detail",
    )
