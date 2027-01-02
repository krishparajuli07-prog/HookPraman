"""Run the fictional lab or open a local, persistent demonstration."""

import argparse
import json
import secrets
import sqlite3
import sys
import warnings
from getpass import GetPassWarning, getpass
from pathlib import Path
from tempfile import TemporaryDirectory

from .console import serve_console
from .custody import _write, provision, unlock
from .scenarios import observations, run


def _prompt(label: str) -> str:
    """Refuse getpass's visible-input fallback before it reads a secret."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            return getpass(label)
        except (GetPassWarning, EOFError):
            raise RuntimeError("a private terminal with hidden input is required") from None


def initialise(data: Path, offline: Path) -> None:
    runtime = _prompt("New service passphrase (14+ characters) ")
    admin = _prompt("Different offline CA passphrase (14+ characters) ")
    if secrets.compare_digest(runtime.encode(), admin.encode()):
        raise ValueError("separate passphrases required")
    salt, ca_salt = secrets.token_bytes(16), secrets.token_bytes(16)
    provision(data, offline, unlock(runtime, salt), unlock(admin, ca_salt))
    _write(data / "runtime.salt", salt)
    _write(offline / "admin.salt", ca_salt)
    print("Provisioned. Disconnect the offline folder before starting services.")


def main() -> None:
    parser = argparse.ArgumentParser(description="HookPraman local repair webhook lab")
    commands = parser.add_subparsers(dest="experiment", required=True)
    for name in ("demo", "attacks", "orders", "https-demo", "restart-demo"):
        command = commands.add_parser(name)
        if name == "restart-demo":
            command.add_argument(
                "--only",
                choices=["register", "desk", "both"],
                default="both",
                help="restart only the named service or both (default)",
            )
        command.add_argument(
            "--json", action="store_true", help="print measured register results as JSON"
        )
    init = commands.add_parser("init", help="create a new lab in two separate directories")
    init.add_argument("--state", type=Path, required=True)
    init.add_argument("--offline", type=Path, required=True)
    console = commands.add_parser("console", help="open the local operator and manager views")
    console.add_argument("--state", type=Path)
    parser.set_defaults(only="both")
    args = parser.parse_args()
    try:
        if args.experiment in ("init", "console") and not (
            sys.stdin.isatty() and sys.stdout.isatty()
        ):
            raise RuntimeError("run this command in a private terminal")
        if args.experiment == "init":
            initialise(args.state, args.offline)
        elif args.experiment == "console":
            if args.state:
                master = unlock(
                    _prompt("Service passphrase "), (args.state / "runtime.salt").read_bytes()
                )
                serve_console(args.state, master)
            else:
                with TemporaryDirectory(prefix="hookpraman-") as folder:
                    base = Path(folder)
                    master = secrets.token_bytes(32)
                    provision(base / "online", base / "offline", master, secrets.token_bytes(32))
                    serve_console(base / "online", master)
        elif args.json:
            print(json.dumps(observations(args.experiment, args.only), indent=2))
        else:
            for row in run(args.experiment, args.only):
                print(row)
    except sqlite3.Error:
        parser.exit(1, "Lab stopped. Check the original register and version databases together.\n")
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(1, f"Lab stopped. {error}\n")
    except KeyboardInterrupt:
        parser.exit(0 if args.experiment == "console" else 130)


if __name__ == "__main__":
    main()
