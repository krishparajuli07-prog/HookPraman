"""A real Linux terminal must be able to stop both services and recover their state."""

import secrets
import sys

import httpx
import pexpect
import pytest

from hookpraman.__main__ import initialise


def test_console_stop_and_reopen(tmp_path, monkeypatch):
    master = secrets.token_urlsafe(32)
    prompts = iter((master, secrets.token_urlsafe(32)))
    monkeypatch.setattr("hookpraman.__main__.getpass", lambda _: next(prompts))
    data = tmp_path / "state"
    initialise(data, tmp_path / "ca")
    for expected in ("new", "retry"):
        child = pexpect.spawn(
            sys.executable,
            ["-m", "hookpraman", "console", "--state", str(data)],
            encoding="utf-8",
            timeout=25,
        )
        try:
            child.expect_exact("Service passphrase ")
            child.sendline(master)
            child.expect(r"Open (http://127.0.0.1:\d+)")
            url = child.match.group(1)
            child.expect(r"Repair desk access code (\S+)")
            token = child.match.group(1)
            child.expect_exact("invalidates both codes.")
            with httpx.Client(base_url=url, trust_env=False, timeout=8) as client:
                response = client.post("/api/send/41", headers={"Authorization": "Bearer " + token})
                assert response.json()["delivery"] == expected
            child.sendcontrol("c")
            child.expect(pexpect.EOF)
            assert "Traceback" not in child.before
        except pexpect.ExceptionPexpect:
            pytest.fail("interactive console did not start or stop cleanly", pytrace=False)
        finally:
            child.close(force=True)
        assert child.exitstatus == 0
