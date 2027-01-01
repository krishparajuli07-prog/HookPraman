"""Short-lived loopback services for a real HTTPS test with fictional data."""

import hmac
import os
import secrets
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Request

from .api import create_app
from .envelope import Signed, seal
from .events import Rejected
from .fixtures import example
from .lab import Lab
from .observations import Delivery
from .pki import Authority, Trust, utc_now
from .register import Snapshot

PEM = serialization.Encoding.PEM


def _tls_files(folder: Path, issuer: Authority) -> tuple[Path, Path, str]:
    """Encrypt the temporary PKCS#8 file with a random, process-only unlock secret."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = issuer.loopback_tls(key.public_key(), utc_now())
    chain = folder / "chain.pem"
    chain.write_bytes(cert.public_bytes(PEM) + issuer.cert.public_bytes(PEM))
    password = secrets.token_urlsafe(32)
    encrypted = key.private_bytes(
        PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("ascii")),
    )
    private = folder / "server.key"
    fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(encrypted)
    return chain, private, password


def _context(trust: Trust) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=trust.root.public_bytes(PEM).decode("ascii"))
    return ctx


@contextmanager
def _serve(app: FastAPI, issuer: Authority) -> Iterator[str]:
    with TemporaryDirectory(prefix="hookpraman-tls-") as tmp, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"https://127.0.0.1:{sock.getsockname()[1]}"
        chain, private, password = _tls_files(Path(tmp), issuer)
        config = uvicorn.Config(
            app,
            log_config=None,
            access_log=False,
            log_level="error",
            ws="none",
            ssl_keyfile=str(private),
            ssl_certfile=str(chain),
            ssl_keyfile_password=password,
            lifespan="off",
            proxy_headers=False,
            timeout_graceful_shutdown=3,
        )
        # Force certificate loading in the calling thread so startup failures propagate.
        config.load()
        private.unlink()
        server = uvicorn.Server(config)
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            limit = time.monotonic() + 5
            while not server.started:
                if not worker.is_alive() or time.monotonic() >= limit:
                    raise RuntimeError("HTTPS server did not start")
                time.sleep(0.01)
            yield url
        finally:
            server.should_exit = True
            worker.join(timeout=5)
            if worker.is_alive():
                raise RuntimeError("HTTPS server did not stop")


def _publisher(
    destination: str,
    client: httpx.Client,
    token: str,
    snapshots: dict[int, Signed],
    trust: Trust,
    recipient: x509.Certificate,
    refresh: Callable[[], Trust] | None = None,
) -> FastAPI:
    """Only the demo driver may request enrolled fixtures. No arbitrary URL or input."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"service": "repair-desk", "status": "up"}

    @app.post("/demo/{sequence}")
    def publish(sequence: int, request: Request) -> dict[str, object]:
        supplied = request.headers.get("authorization", "").encode()
        if not hmac.compare_digest(supplied, f"Bearer {token}".encode()):
            raise HTTPException(403, "forbidden")
        if sequence not in snapshots:
            raise HTTPException(404, "unknown snapshot")
        try:
            current = refresh() if refresh else trust
            signed = snapshots[sequence]
            signed.verify(current, utc_now())
            wire = seal(signed, "college-demo", recipient, current, utc_now())
            result = client.post(
                destination + "/webhooks/repairs",
                content=wire,
                headers={"Content-Type": "application/octet-stream"},
            )
            if result.status_code == 400:
                raise HTTPException(409, "update refused")
            result.raise_for_status()
            return result.json()
        except Rejected:
            raise HTTPException(409, "update refused") from None
        except (sqlite3.Error, OSError):
            raise HTTPException(503, "register unavailable") from None
        except httpx.HTTPError:
            raise HTTPException(502, "receipt unavailable") from None

    return app


def https_steps(folder: Path) -> list[Delivery]:
    """Start both applications and require certificate-verified HTTPS for every hop."""
    lab = Lab.fresh(folder / "https.db")
    token = secrets.token_urlsafe(32)
    snapshots = {n: lab.technician.sign(example(n)) for n in (41, 42)}
    trust = lab.receiver.trust
    rows = []
    with (
        _serve(create_app(lab.receiver), lab.issuer) as register,
        httpx.Client(verify=_context(trust), trust_env=False, timeout=5) as outbound,
        _serve(
            _publisher(register, outbound, token, snapshots, trust, lab.receiver.cert), lab.issuer
        ) as desk,
        httpx.Client(verify=_context(trust), trust_env=False, timeout=5) as driver,
    ):
        for url in (register, desk):
            driver.get(url + "/health").raise_for_status()
        if driver.post(desk + "/demo/41").status_code != 403 or lab.state() is not None:
            raise RuntimeError("unprotected publisher")
        for n, decision, expected in (
            (41, "new", Snapshot(41, "available", 1)),
            (42, "new", Snapshot(42, "out_of_service", 2)),
            (41, "retry", Snapshot(42, "out_of_service", 2)),
        ):
            res = driver.post(desk + f"/demo/{n}", headers={"Authorization": f"Bearer {token}"})
            res.raise_for_status()
            data = res.json()
            current = lab.state()
            if data["delivery"] != decision or data["sequence"] != n or current != expected:
                raise RuntimeError("incorrect delivery result")
            rows.append(Delivery(data["sequence"], data["delivery"], current))
    return rows


def https_demo(folder: Path) -> list[str]:
    return ["HTTPS  " + row.line() for row in https_steps(folder)]
