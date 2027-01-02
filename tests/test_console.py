"""Only the desk may send. Browser responses contain no notes, keys or grants."""

import asyncio
import secrets

import httpx
import pytest

from hookpraman.__main__ import initialise
from hookpraman.console import console_app
from hookpraman.custody import derive, private_key, unlock
from hookpraman.fixtures import example
from hookpraman.services import services


def test_two_users_and_isolated_checks(tmp_path, monkeypatch):
    data, offline = tmp_path / "live", tmp_path / "ca"
    passwords = [secrets.token_urlsafe(24) for _ in range(2)]
    prompts = iter(passwords)
    monkeypatch.setattr("hookpraman.__main__.getpass", lambda _: next(prompts))
    initialise(data, offline)
    admin = unlock(passwords[1], (offline / "admin.salt").read_bytes())
    private_key(offline, "issuer", admin)
    offline.rename(tmp_path / "disconnected")
    master = unlock(passwords[0], (data / "runtime.salt").read_bytes())
    with pytest.raises(ValueError):
        private_key(data, "register", derive(secrets.token_bytes(32), "register"))
    codes = {r: secrets.token_urlsafe(24) for r in ("desk", "manager")}
    desk = {"Authorization": "Bearer " + codes["desk"]}
    manager = {"Authorization": "Bearer " + codes["manager"]}
    with services(data, master) as pair:
        asyncio.run(_exercise(pair, codes, desk, manager))


async def _exercise(pair, codes, desk, manager):
    transport = httpx.ASGITransport(app=console_app(pair, codes))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as browser:
        for path in ("/", "/static/console.css", "/static/console.js"):
            response = await browser.get(path)
            assert response.status_code == 200 and all(
                c not in response.text for c in codes.values()
            )
        assert (await browser.get("/api/state")).status_code == 401
        assert (await browser.get("/api/state", headers=manager)).json()["role"] == "manager"
        for path in ("/api/send/41", "/api/checks"):
            assert (await browser.post(path, headers=manager)).status_code == 403
            assert (
                await browser.post(path, headers={**desk, "Origin": "https://example.org"})
            ).status_code == 403
        assert (await browser.post("/api/send/99", headers=desk)).status_code == 404
        assert not pair.state()
        for number, expected in ((41, "new"), (42, "new"), (41, "retry")):
            result = await browser.post(f"/api/send/{number}", headers=desk)
            assert result.json()["delivery"] == expected
        assert (await browser.post("/api/send/40", headers=desk)).status_code == 409
        checks = (await browser.post("/api/checks", headers=desk)).json()["checks"]
        assert len(checks) == 8 and all(c["expected"] == c["reason"] for c in checks)
        for check in checks:
            assert set(check) == {"name", "reason", "expected", "register"}
            assert check["register"] == {"sequence": 41, "status": "available", "count": 1}
        state = await browser.get("/api/state", headers=manager)
        assert state.headers["cache-control"] == "no-store"
        assert [e["sequence"] for e in state.json()["entries"]] == [42, 41]
        assert set(state.json()["entries"][0]) == {"sequence", "event_id", "status"}
        assert example(41).notes not in state.text and pair.token not in state.text
