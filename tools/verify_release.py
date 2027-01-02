"""Rehearse an immutable Git snapshot in a disposable environment on Linux."""

import argparse
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tomllib
import venv
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
DEMOS = {
    "demo": ("demo",),
    "https-demo": ("https-demo",),
    "restart-demo": ("restart-demo",),
    "restart-desk": ("restart-demo", "--only", "desk"),
    "restart-register": ("restart-demo", "--only", "register"),
    "attacks": ("attacks",),
    "orders": ("orders",),
}


def reference_for(path: Path, revision: str, tree: str) -> dict:
    """A locally rehearsed tree can have a different commit from its published copy."""
    try:
        reference = json.loads(path.read_text(encoding="utf-8"))
        published = reference.get("provenance", {}).get("branch_commit", reference["commit"])
        expected_tree = reference["tree"]
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise SystemExit("Cannot read the reference report.") from None
    if published != revision or expected_tree != tree:
        raise SystemExit("Reference commit or tree does not match this checkout.")
    return reference


def compare(reference: dict, report: dict) -> None:
    # Python's direct equality treats True as 1. Compare typed JSON values instead.
    for field in ("passed", "skipped", "checks", "observations"):
        if json.dumps(reference.get(field), sort_keys=True) != json.dumps(
            report[field], sort_keys=True
        ):
            raise SystemExit(f"Reference mismatch in {field}. No report emitted.")


def fish_version() -> str:
    if not shutil.which("fish"):
        raise SystemExit("Fish is required for this check.")
    result = subprocess.run(["fish", "--version"], capture_output=True, text=True)
    if result.returncode or not result.stdout.startswith("fish, version "):
        raise SystemExit("Could not identify Fish.")
    return result.stdout.strip()


def command(python: Path, args: tuple[str, ...], fish: bool) -> list[str]:
    argv = [str(python), "-I", "-m", *args]
    if fish and args[0] == "hookpraman":
        # Values are positional arguments, never part of the Fish program.
        return ["fish", "--no-config", "-c", 'exec "$argv[1]" $argv[2..-1]', *argv]
    return argv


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


def verify(folder: Path, *, baseline: Path | None = None, fish: bool = False) -> dict:
    source, env = folder / "source", folder / "env"
    revision, tree = snapshot(source)
    reference = reference_for(baseline, revision, tree) if baseline else None
    shell = fish_version() if fish else None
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
            command(python, args, fish), cwd=source, env=settings, capture_output=True, text=True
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
    for name, arguments in DEMOS.items():
        try:
            rows = json.loads(run("hookpraman", *arguments, "--json"))
        except ValueError:
            raise SystemExit(f"Invalid demonstration output for {name}") from None
        if not isinstance(rows, list) or not rows:
            raise SystemExit(f"Missing demonstration output for {name}")
        observations[name] = rows
    packages = json.loads(run("pip", "list", "--format=json", "--disable-pip-version-check"))
    report = {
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

    if shell:
        report["demo_shell"] = shell
    if reference is not None:
        compare(reference, report)
        report["reference_matched"] = True
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path, help="require matching release evidence")
    parser.add_argument("--fish", action="store_true", help="launch every demo through Fish")
    parser.add_argument("--cachyos-fish", action="store_true", help="require CachyOS and Fish")
    args = parser.parse_args()
    if args.cachyos_fish:
        if not args.compare:
            parser.error("--cachyos-fish requires --compare and a reference report")
        if platform.freedesktop_os_release()["ID"] != "cachyos":
            raise SystemExit("This check requires CachyOS. No report emitted.")
    with TemporaryDirectory(prefix="hookpraman-release-") as tmp:
        report = verify(Path(tmp), baseline=args.compare, fish=args.fish or args.cachyos_fish)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
