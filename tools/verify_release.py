"""Rehearse an immutable Git snapshot in a disposable environment on Linux."""

import io
import json
import os
import platform
import subprocess
import sys
import tarfile
import tomllib
import venv
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
DEMOS = ("demo", "https-demo", "restart-demo", "attacks", "orders")


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def snapshot(source: Path) -> tuple[str, str]:
    revision = git("rev-parse", "--verify", "HEAD").decode().strip()
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Use a clean checkout. Local changes have been left untouched.")
    tree = git("rev-parse", revision + "^{tree}").decode().strip()
    archive = git("archive", "--format=tar", revision)
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        bundle.extractall(source, filter="data")
    return revision, tree


def verify(folder: Path) -> dict:
    source, env = folder / "source", folder / "env"
    revision, tree = snapshot(source)
    metadata = tomllib.loads((source / "pyproject.toml").read_text())
    if metadata["project"]["license"] != "MIT" or not (source / "LICENSE").read_text().startswith(
        "MIT License"
    ):
        raise SystemExit("Check the licence and package metadata.")
    print(f"Testing {revision} in a new environment", file=sys.stderr)
    venv.create(env, with_pip=True)
    python = env / "bin/python"
    # Keep the test runner independent of shell activation and local pytest selection.
    settings = os.environ.copy()
    for key in (
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PIP_TARGET",
        "PIP_PREFIX",
        "PIP_ROOT",
        "PIP_USER",
    ):
        settings.pop(key, None)
    settings["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"

    def run(*args: str) -> str:
        print("Checking", *args, file=sys.stderr, flush=True)
        result = subprocess.run(
            [python, "-I", "-m", *args], cwd=source, env=settings, capture_output=True, text=True
        )
        if result.returncode:
            # Avoid copying pip credentials, interactive test output or paths into evidence.
            raise SystemExit(f"Failed at {' '.join(args)}. Run that step locally for details.")
        return result.stdout

    run("pip", "install", "--disable-pip-version-check", "--no-input", ".[dev]")
    run("pip", "check")
    run("ruff", "check", ".")
    run("ruff", "format", "--check", ".")
    run("pytest", "-q", "--require-integration", "--junitxml=results.xml")
    cases = ElementTree.parse(source / "results.xml").findall(".//testcase")
    if not cases or any(
        case.find(tag) is not None for case in cases for tag in ("skipped", "failure", "error")
    ):
        raise SystemExit("Release verification requires a full run with no skips.")
    observations = {}
    for name in DEMOS:
        try:
            rows = json.loads(run("hookpraman", name, "--json"))
        except ValueError:
            raise SystemExit(f"Invalid demonstration output for {name}") from None
        if not isinstance(rows, list) or not rows:
            raise SystemExit(f"Missing demonstration output for {name}")
        observations[name] = rows
    packages = json.loads(run("pip", "list", "--format=json", "--disable-pip-version-check"))
    return {
        "commit": revision,
        "tree": tree,
        "os": platform.freedesktop_os_release()["ID"],
        "python": platform.python_version(),
        "versions": {pkg["name"]: pkg["version"] for pkg in packages},
        "observations": observations,
        "passed": len(cases),
        "skipped": 0,
        "checks": ["MIT header", "pip check", "ruff check", "ruff format", *DEMOS],
    }


if __name__ == "__main__":
    with TemporaryDirectory(prefix="hookpraman-release-") as tmp:
        report = verify(Path(tmp))
    print(json.dumps(report, sort_keys=True, indent=2))
