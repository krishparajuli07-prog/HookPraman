"""Persistent labs require private prompts and retain decisions across real restarts."""

import secrets
import subprocess
import sys
import warnings
from getpass import GetPassWarning

import httpx
import pexpect
import pytest

from hookpraman.__main__ import initialise


def test_no_echo_fallback(tmp_path, monkeypatch):
    """If the terminal cannot disable echo, do not continue into plaintext input."""

    def fallback(_):
        warnings.warn("echo cannot be disabled", GetPassWarning, stacklevel=2)
        pytest.fail("continued past unsafe prompt", pytrace=False)

    monkeypatch.setattr("hookpraman.__main__.getpass", fallback)
    with pytest.raises(RuntimeError, match="private terminal"):
        initialise(tmp_path / "data", tmp_path / "ca")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("command", ["init", "console"])
def test_redirected_prompts_refused(tmp_path, command):
    """There is no terminal. Never read piped passwords or create a partial lab."""
    args = [sys.executable, "-m", "hookpraman", command, "--state", str(tmp_path / "state")]
    if command == "init":
        args += ["--offline", str(tmp_path / "ca")]
    result = subprocess.run(
        args, input=b"", capture_output=True, start_new_session=True, timeout=10
    )
    assert result.returncode == 1
    assert not result.stdout
    assert b"private terminal" in result.stderr
    assert b"Traceback" not in result.stderr and b"passphrase" not in result.stderr
    assert not list(tmp_path.iterdir())


def test_console_stop_and_reopen(tmp_path):
    """Real prompts, detached CA, fresh codes and the original receipt after restart."""
    master, admin = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    data, offline = tmp_path / "state", tmp_path / "ca"
    child = pexpect.spawn(
        sys.executable,
        ["-m", "hookpraman", "init", "--state", str(data), "--offline", str(offline)],
        encoding="utf-8",
        timeout=20,
    )
    try:
        for prompt, value in (("New service", master), ("Different offline CA", admin)):
            child.expect_exact(prompt + " passphrase (14+ characters) ")
            if not child.waitnoecho(timeout=3):
                pytest.fail("terminal echo enabled", pytrace=False)
            child.sendline(value)
        child.expect_exact("Provisioned.")
        child.expect(pexpect.EOF)
    except pexpect.ExceptionPexpect:
        pytest.fail("interactive provisioning failed", pytrace=False)
    finally:
        child.close(force=True)
    assert child.exitstatus == 0
    offline.rename(tmp_path / "disconnected")
    previous = []
    for launch in range(2):
        child = pexpect.spawn(
            sys.executable,
            ["-m", "hookpraman", "console", "--state", str(data)],
            encoding="utf-8",
            timeout=25,
        )
        try:
            child.expect_exact("Service passphrase ")
            if not child.waitnoecho(timeout=3):
                pytest.fail("terminal echo enabled", pytrace=False)
            child.sendline(master)
            child.expect(r"Open (http://127.0.0.1:\d+)")
            url = child.match.group(1)
            child.expect(r"Repair desk access code (\S+)")
            desk = {"Authorization": "Bearer " + child.match.group(1)}
            child.expect(r"Manager access code\s+(\S+)")
            manager = {"Authorization": "Bearer " + child.match.group(1)}
            child.expect_exact("invalidates both codes.")
            with httpx.Client(base_url=url, trust_env=False, timeout=8) as client:
                for stale in previous:
                    assert client.get("/api/state", headers=stale).status_code == 401
                previous = [desk, manager]
                assert client.post("/api/send/42", headers=manager).status_code == 403
                if launch == 0:
                    original = client.post("/api/send/41", headers=desk).json()
                    assert original["delivery"] == "new"
                    assert (
                        client.get("/api/state", headers=manager).json()["entries"][0]["sequence"]
                        == 41
                    )
                else:
                    assert client.post("/api/send/42", headers=desk).json()["delivery"] == "new"
                    before = client.get("/api/state", headers=manager).json()["entries"]
                    retry = client.post("/api/send/41", headers=desk).json()
                    assert retry == {**original, "delivery": "retry"}
                    assert client.post("/api/send/40", headers=desk).status_code == 409
                    after = client.get("/api/state", headers=manager).json()["entries"]
                    assert before == after
                    assert [(r["sequence"], r["status"]) for r in after] == [
                        (42, "out_of_service"),
                        (41, "available"),
                    ]
            child.sendcontrol("c")
            child.expect(pexpect.EOF)
            if "Traceback" in child.before:
                pytest.fail("console shutdown failed", pytrace=False)
        except pexpect.ExceptionPexpect:
            pytest.fail("interactive console did not start or stop cleanly", pytrace=False)
        finally:
            child.close(force=True)
        assert child.exitstatus == 0
