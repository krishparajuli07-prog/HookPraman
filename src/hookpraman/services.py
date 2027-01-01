"""Two independent, restartable loopback HTTPS processes with provisioned identities."""

import multiprocessing
import os
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import uvicorn

from .api import create_app
from .custody import Store, certificate, derive, key_password, private_key, provision
from .envelope import Signed, seal
from .fixtures import example
from .https_lab import _publisher
from .lab import COLLEGE, TECH
from .observations import Delivery
from .pki import utc_now
from .receiver import Receiver
from .register import Register, Snapshot


def _client(data: Path, role: str, **options) -> httpx.Client:
    # A separate pinned leaf per destination, even though both use the same loopback IP.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(data / f"{role}-tls.pem"))
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return httpx.Client(verify=ctx, timeout=5, trust_env=False, **options)


def _drop_ack(response: httpx.Response) -> None:
    """Test-only fault. Discard the first successful reply before the desk reads it."""
    if response.status_code == 200:
        response.close()
        raise httpx.ReadError("simulated lost reply", request=response.request)


def _worker(data: Path, role: str, secret: bytes, sock, stop, destination, token, lose_reply):
    # Ctrl+C belongs to the console. The parent stops children in dependency order.
    os.setpgrp()
    store = Store(data)
    trust = store.trust()
    recipient = certificate(data, "register")
    trust.check(recipient, COLLEGE, utc_now())
    key = private_key(data, role, secret)
    private_key(data, role + "-tls", secret)
    with ExitStack() as stack:
        if role == "register":
            receiver = Receiver(
                COLLEGE.organisation,
                frozenset({(TECH.organisation, TECH.name, "L-07")}),
                key,
                recipient,
                trust,
                Register(data, persistent=True),
                store.trust,
            )
            app = create_app(receiver)
        else:
            # The hook is installed only for the controlled recovery experiment.
            hooks = [_drop_ack] if lose_reply else []
            client = stack.enter_context(_client(data, "register", event_hooks={"response": hooks}))
            snapshots = {n: store.snapshot(n, secret) for n in (40, 41, 42)}
            app = _publisher(destination, client, token, snapshots, trust, recipient, store.trust)
        config = uvicorn.Config(
            app,
            log_config=None,
            access_log=False,
            log_level="error",
            ws="none",
            lifespan="off",
            proxy_headers=False,
            timeout_graceful_shutdown=3,
            ssl_keyfile=str(data / f"{role}-tls.key"),
            ssl_certfile=str(data / f"{role}-chain.pem"),
            ssl_keyfile_password=key_password(secret, role + "-tls").decode("ascii"),
        )
        server = uvicorn.Server(config)

        def wait_for_stop():
            # Only the supervisor holds the write end. Closing it signals EOF,
            # including when the supervisor exits without sending a message.
            with stop, suppress(EOFError):
                stop.recv_bytes()
            server.should_exit = True

        threading.Thread(target=wait_for_stop, daemon=True).start()
        server.run(sockets=[sock])


@contextmanager
def _process(data: Path, role: str, secret: bytes, destination=None, token=None, lose_reply=False):
    ctx = multiprocessing.get_context("spawn")
    reader, writer = ctx.Pipe(duplex=False)
    with reader, writer, socket.socket() as sock, _client(data, role) as client:
        sock.bind(("127.0.0.1", 0))
        url = f"https://127.0.0.1:{sock.getsockname()[1]}"
        proc = ctx.Process(
            target=_worker,
            name=f"hookpraman-{role}",
            args=(data, role, secret, sock, reader, destination, token, lose_reply),
        )
        proc.start()
        try:
            reader.close()  # The spawned worker owns its copy.
            deadline = time.monotonic() + 12
            while proc.is_alive() and time.monotonic() < deadline:
                try:
                    check = client.get(url + "/health", timeout=0.5)
                    if check.status_code == 200 and check.json().get("status") == "up":
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.05)
            else:
                raise RuntimeError(f"{role} could not start")
            client.close()  # Release the readiness connection before shutdown.
            yield url, proc.pid
        finally:
            writer.close()
            proc.join(6)
            if proc.is_alive():
                proc.terminate()
                proc.join(3)
            if proc.exitcode != 0:
                raise RuntimeError(f"{role} process failed")
            proc.close()


@dataclass(frozen=True)
class Services:
    data: Path
    register: str
    desk: str
    pids: tuple[int, int]
    token: str = field(repr=False)

    def send(self, number: int) -> httpx.Response:
        with _client(self.data, "desk") as client:
            return client.post(
                f"{self.desk}/demo/{number}", headers={"Authorization": f"Bearer {self.token}"}
            )

    def state(self) -> Snapshot | None:
        return Register(self.data, persistent=True).current(
            TECH.organisation, COLLEGE.organisation, "L-07"
        )


@contextmanager
def services(data: Path, master: bytes, *, lose_reply: bool = False) -> Iterator[Services]:
    """The supervisor retains the master and never needs the CA keys."""
    private_key(data, "register", derive(master, "register"))
    # Reject incomplete history before spawning children or publishing a URL.
    Store(data).trust()
    Register(data, persistent=True).current(TECH.organisation, COLLEGE.organisation, "L-07")
    token = secrets.token_urlsafe(32)
    with (
        _process(data, "register", derive(master, "register")) as (register, rpid),
        _process(data, "desk", derive(master, "desk"), register, token, lose_reply) as (desk, dpid),
    ):
        yield Services(data, register, desk, (rpid, dpid), token)


def _conflict(pair: Services, master: bytes) -> int:
    """A differently signed event with the same ID and a fresh sequence."""
    data = pair.data
    event = example(41).model_copy(update={"sequence": 43})
    signed = Signed.create(
        event, private_key(data, "desk", derive(master, "desk")), certificate(data, "desk")
    )
    wire = seal(
        signed, COLLEGE.organisation, certificate(data, "register"), Store(data).trust(), utc_now()
    )
    with _client(data, "register") as client:
        response = client.post(
            pair.register + "/webhooks/repairs",
            content=wire,
            headers={"Content-Type": "application/octet-stream"},
        )
        return response.status_code


def recovery_steps(folder: Path) -> list[Delivery]:
    """Inject an acknowledgement loss and observe each committed state after recovery."""
    data = folder / "online"
    master = secrets.token_bytes(32)
    provision(data, folder / "offline", master, secrets.token_bytes(32))
    rows = []
    initial = Snapshot(41, "available", 1)
    with services(data, master, lose_reply=True) as first:
        result = first.send(41)
        current = first.state()
        if result.status_code != 502 or current != initial:
            raise RuntimeError("lost acknowledgement did not follow a committed write")
        rows.append(Delivery(41, "reply lost", current))
    with services(data, master) as second:
        current = second.state()
        if set(first.pids) & set(second.pids) or current != initial:
            raise RuntimeError("process restart failed")
        rows.append(Delivery(None, "HTTPS restarted", current))
        expected = Snapshot(42, "out_of_service", 2)
        for n, decision in ((42, "new"), (41, "retry")):
            receipt = second.send(n).raise_for_status().json()
            current = second.state()
            if (
                receipt
                != {
                    "event_id": example(n).event_id,
                    "sequence": n,
                    "outcome": "accepted",
                    "delivery": decision,
                }
                or current != expected
            ):
                raise RuntimeError("recovery failed")
            rows.append(Delivery(n, receipt["delivery"], current))
        code = _conflict(second, master)
        current = second.state()
        if code != 400 or current != expected:
            raise RuntimeError("conflicting ID was not rejected")
        rows.append(Delivery(43, "reused ID rejected", current))
        late = second.send(40)
        current = second.state()
        if late.status_code != 409 or current != expected:
            raise RuntimeError("stale update was not rejected")
        rows.append(Delivery(40, "late rejected", current))
    return rows


def restart_demo(folder: Path) -> list[str]:
    return [row.line() for row in recovery_steps(folder)]
