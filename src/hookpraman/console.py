"""A single-machine demonstration. No browser access to keys, raw events or notes."""

import hmac
import secrets
import socket
import sqlite3
import sys
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .custody import ROLES, Store, certificate, derive, private_key
from .events import Rejected
from .pki import utc_now
from .scenarios import rejection_checks
from .services import Services, services
from .storage import paired


def _history(data: Path) -> list[dict]:
    """The manager reads a limited projection through a read-only SQLite connection."""
    with paired(data) as db:
        db.row_factory = sqlite3.Row
        return [
            dict(row)
            for row in db.execute(
                """SELECT event_id,sequence,status FROM accepted
               WHERE provider=? AND college=? AND asset=? ORDER BY sequence DESC""",
                ("repair-demo", "college-demo", "L-07"),
            )
        ]


def console_app(pair: Services, codes: dict[str, str]) -> FastAPI:
    if (
        set(codes) != {"desk", "manager"}
        or len(set(codes.values())) != 2
        or not all(codes.values())
    ):
        raise ValueError("two different role codes required")
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])

    @app.middleware("http")
    async def headers(request: Request, call_next):
        origin = request.headers.get("origin")
        if origin and origin != f"http://{request.headers.get('host')}":
            return Response(status_code=403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; "
                "object-src 'none'; base-uri 'none'; form-action 'none'",
            }
        )
        return response

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(OSError)
    async def unavailable(request: Request, error: Exception):
        return JSONResponse({"detail": "register unavailable"}, status_code=503)

    def authorised(request: Request, *, write: bool = False) -> str:
        supplied = request.headers.get("authorization", "").encode()
        for role, code in codes.items():
            if hmac.compare_digest(supplied, f"Bearer {code}".encode()):
                if write and role != "desk":
                    raise HTTPException(403, "read-only access")
                try:
                    trust = Store(pair.data).trust()
                    trust.check(certificate(pair.data, role), ROLES[role], utc_now())
                except ValueError:
                    raise HTTPException(403, "identity unavailable") from None
                return role
        raise HTTPException(401, "enter a valid access code")

    @app.get("/")
    def index():
        return Response(
            files("hookpraman").joinpath("web/index.html").read_bytes(), media_type="text/html"
        )

    @app.get("/static/{name}")
    def resource(name: str):
        types = {"console.css": "text/css", "console.js": "text/javascript"}
        if name not in types:
            raise HTTPException(404)
        return Response(
            files("hookpraman").joinpath("web", name).read_bytes(), media_type=types[name]
        )

    @app.get("/api/state")
    def state(request: Request):
        role = authorised(request)
        return {"role": role, "identity": ROLES[role].name, "entries": _history(pair.data)}

    @app.post("/api/send/{number}")
    def send(number: int, request: Request):
        authorised(request, write=True)
        if number not in (40, 41, 42):
            raise HTTPException(404, "unknown snapshot")
        try:
            result = pair.send(number)
        except httpx.HTTPError:
            raise HTTPException(503, "desk unavailable") from None
        if result.status_code != 200:
            if result.status_code == 409:
                raise HTTPException(409, "update refused")
            raise HTTPException(502, "receipt unavailable")
        return result.json()

    @app.post("/api/checks")
    def checks(request: Request):
        authorised(request, write=True)
        # This operates on an isolated temporary register, never the live one.
        with TemporaryDirectory(prefix="hookpraman-checks-") as folder:
            return {"checks": rejection_checks(Path(folder))}

    return app


def serve_console(data: Path, master: bytes) -> None:
    """Issue temporary local access codes only after checking custody and identity."""
    if not sys.stdout.isatty():
        raise RuntimeError("start the console from a private interactive terminal")
    codes = {}
    for role in ("desk", "manager"):
        key = private_key(data, role, derive(master, role))
        public = Store(data).trust().check(certificate(data, role), ROLES[role], utc_now())
        if key.public_key() != public:
            raise Rejected("key_mismatch")
        codes[role] = secrets.token_urlsafe(24)
    with services(data, master) as pair, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(32)  # Accept a local connection as soon as the URL is shown.
        print(f"Open http://127.0.0.1:{sock.getsockname()[1]} in two local tabs.")
        print("Repair desk access code", codes["desk"])
        print("Manager access code    ", codes["manager"])
        print("Keep codes private. Ctrl+C stops the lab and invalidates both codes.")
        server = uvicorn.Server(
            uvicorn.Config(
                console_app(pair, codes),
                log_config=None,
                access_log=False,
                log_level="error",
                ws="none",
                lifespan="off",
                proxy_headers=False,
            )
        )
        server.run(sockets=[sock])
