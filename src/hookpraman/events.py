"""Strict single-snapshot contract. No re-serialisation during signature checks."""

import json
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_EVENT_BYTES = 8192
Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")]
Status = Literal["under_repair", "available", "out_of_service"]


class Rejected(ValueError):
    """A short internal reason code that contains no input values."""


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Rejected("invalid_event")
    return fields


class RepairEvent(BaseModel):
    """One full asset snapshot. A retry must preserve the signed bytes."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)

    event_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    )
    college: Identifier
    provider: Identifier
    technician: Identifier
    asset: Identifier
    sequence: int = Field(ge=1, le=2**63 - 1)
    status: Status
    notes: str = Field(max_length=1024, repr=False)

    def encode(self) -> bytes:
        return self.model_dump_json().encode("utf-8")

    @classmethod
    def parse(cls, data: bytes) -> Self:
        if len(data) > MAX_EVENT_BYTES:
            raise Rejected("invalid_event")
        try:
            obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
            return cls.model_validate(obj)
        except (ValueError, ValidationError, RecursionError):
            raise Rejected("invalid_event") from None
