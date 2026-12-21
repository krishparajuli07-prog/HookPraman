"""Use real loopback sockets. These checks must run in CI too."""

import stat
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from hookpraman.api import create_app
from hookpraman.https_lab import _context, _serve, _tls_files, https_demo
from hookpraman.lab import Lab


def test_https_services(tmp_path: Path) -> None:
    """The two services start and carry the protected 41, 42, 41 sequence over HTTPS."""
    rows = https_demo(tmp_path)
    assert len(rows) == 3
    assert "retry" in rows[-1] and "current=42" in rows[-1] and "writes=2" in rows[-1]


def test_tls_rejects_wrong_root(lab: Lab, tmp_path: Path) -> None:
    """Pinning a different lab root blocks even the register health request."""
    alien = Lab.fresh(tmp_path / "other.db")
    with (
        _serve(create_app(lab.receiver), lab.issuer) as url,
        httpx.Client(verify=_context(alien.receiver.trust), trust_env=False) as client,
        pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"),
    ):
        client.get(url + "/health")


def test_encrypted_local_key(lab: Lab, tmp_path: Path) -> None:
    """The TLS key has owner-only mode, requires its password and cannot be overwritten."""
    _, key, password = _tls_files(tmp_path, lab.issuer)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    content = key.read_bytes()
    assert content.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with pytest.raises((ValueError, TypeError)):
        load_pem_private_key(content, password=None)
    with pytest.raises(ValueError):
        load_pem_private_key(content, password=b"wrong")
    assert load_pem_private_key(content, password=password.encode()).key_size == 256
    with pytest.raises(FileExistsError):
        _tls_files(tmp_path, lab.issuer)
    assert key.read_bytes() == content
