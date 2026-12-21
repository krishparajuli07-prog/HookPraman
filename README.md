# HookPraman

[![Verification](https://github.com/krishparajuli07-prog/HookPraman/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/krishparajuli07-prog/HookPraman/actions/workflows/ci.yml) · [Progress tracker](https://github.com/krishparajuli07-prog/HookPraman/issues/1) · [Test evidence](docs/evidence.md)

**Can an authentic repair update put a faulty laptop back into circulation?**
A college receives update 41 saying laptop L-07 is available, then update 42 reporting a new
fault. The repair desk never received the first acknowledgement, so it sends 41 again.
HookPraman returns the old receipt and keeps 42 current.

This is a local Python security lab for fictional repair events. The command-line driver
starts two short-lived FastAPI applications on loopback, runs the demonstration, checks
the register and shuts them down. It uses newly generated test keys on each run.
It does not connect to a college or repair provider.

## Run on CachyOS using Fish

Use Python 3.12 or newer with venv and pip. Run these commands from the project directory.
They use the virtual environment directly so no shell activation is required.

```fish
python -m venv .venv
.venv/bin/python -m pip install '.[dev]'
.venv/bin/python -m pip check
.venv/bin/python -m hookpraman https-demo
```

The demo uses two available loopback ports. No system trust settings, cloud account,
environment variables or administrator permissions are required. The first install needs
access to the Python package index. If your Python lacks pip on CachyOS, install the
distribution packages for Python and pip before creating the virtual environment.

| Delivery | Decision | Status in the register | Committed updates |
| --- | --- | --- | --- |
| 41 | New | Available | 1 |
| 42 | New | Out of service | 2 |
| 41 again | Retry | Out of service | 2 |

## Reproduce the checks

```fish
.venv/bin/python -m hookpraman demo
.venv/bin/python -m hookpraman attacks
.venv/bin/python -m hookpraman orders
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
.venv/bin/ruff format --check .
```

- **demo** reopens SQLite before each delivery and re-encrypts the original signed event.
- **https-demo** starts the two services, checks their health, requires publisher
  authorisation and verifies 41, 42, 41 with real TLS connections.
- **attacks** seeds a valid snapshot and checks eight rejection cases in the receiver.
  A wrong reason or a state change fails the command. Only this local experiment exposes
  the detailed reason.
- **orders** checks every permutation of 40, 41 and 42. It compares a simulated ID-only
  rule against the authenticated SQLite receiver. The expected totals are 2/6 and 6/6.
- **pytest** exercises the event contract, trust decisions, key replacement, transport
  errors, concurrent deliveries and rollback. Each test documents what it proves.

## How the project is organised

| Module under `src/hookpraman` | Responsibility |
| --- | --- |
| `events.py`, `fixtures.py` | Strict snapshot contract and fictional L-07 examples |
| `pki.py` | Certificate profiles, two-tier trust, validation and revocation lists |
| `envelope.py` | Sign exact bytes, encrypt, authenticate, open and verify |
| `receiver.py`, `register.py` | Apply authorisation, prevent replay and store accepted changes |
| `api.py`, `https_lab.py` | Binary webhook receiver and temporary HTTPS test services |
| `lab.py`, `scenarios.py`, `__main__.py` | Generate local identities, run experiments and display outcomes |

## Configuration and limits

The lab configures `repair-demo`, `college-demo`, `tech-01` and `L-07` in
`lab.py` and `fixtures.py`. The register checks its own allow-list. Do not replace it with
fields supplied in a request. Every CLI command uses a fresh private temporary directory.
A completed run discards its database and identities.

The repair desk has two pre-signed snapshots. The manager's certificate is tested as a
read-only role. A manager interface, independent long-lived key custody and persistent
revocation-list distribution are still planned. The services share a lab process, so
this version cannot demonstrate isolation between administrative domains. Use synthetic
data only.

See the [protocol and trust model](docs/protocol.md), [test evidence](docs/evidence.md)
and [implementation checklist](CHECKLIST.md). This project uses Python cryptography,
FastAPI, Pydantic, Uvicorn, HTTPX and SQLite. Source is released under the [MIT licence](LICENSE).
