"""FastAPI adapter. Bound input, redact failures and expose only receipts."""

import sqlite3
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from .envelope import MAX_WIRE
from .events import Rejected
from .receiver import Receiver


def create_app(receiver: Receiver) -> FastAPI:
    app = FastAPI(title="HookPraman receiver", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"service": "repair-register", "status": "up"}

    @app.post("/webhooks/repairs")
    async def repairs(request: Request) -> dict[str, object]:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != (
            "application/octet-stream"
        ):
            raise HTTPException(415, "binary envelope required")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_WIRE:
                raise HTTPException(413, "envelope too large")
            body.extend(chunk)
        try:
            receipt = await run_in_threadpool(receiver.receive, bytes(body))
        except Rejected:
            # No certificate details, reason oracle or decrypted input over HTTP.
            raise HTTPException(400, "delivery rejected") from None
        except (sqlite3.Error, OSError):
            raise HTTPException(503, "register unavailable") from None
        return asdict(receipt)

    return app
