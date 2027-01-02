# HookPraman

[![Verification](https://github.com/krishparajuli07-prog/HookPraman/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/krishparajuli07-prog/HookPraman/actions/workflows/ci.yml) · [Progress tracker](https://github.com/krishparajuli07-prog/HookPraman/issues/1) · [Test evidence](docs/evidence.md)

**Can an authentic repair update put a faulty laptop back into circulation?**
A college receives update 41 saying laptop L-07 is available, then update 42 reporting a new
fault. The repair desk never received the first acknowledgement, so it sends 41 again.
HookPraman returns the old receipt and keeps 42 current.

This local Linux lab uses fictional records. Choose the two-user browser console or run
repeatable terminal experiments. A desk sends signed, encrypted snapshots over HTTPS.
A college verifies them and keeps the newest authorised sequence in SQLite. The separate
restart experiment loses a reply after commit and restarts either service or both.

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

## Try both users

Run `.venv/bin/python -m hookpraman console` in a private interactive terminal.
Open the displayed loopback address in two local browser tabs. Use the desk code in
one tab and the manager code in the other. Codes are temporary. Keep the terminal
out of screenshots and recordings.

1. Send 41, then 42. Both tabs should show L-07 out of service with two writes.
2. Send 41 again. The desk gets the saved receipt. The manager still sees 42.
3. Send 40. It is authentic but too old. Run the eight security checks on the
   separate test register. Each result shows the test register at 41, available,
   with one write. The live history should stay at 42 with two entries.
4. Press Ctrl+C in the terminal to stop. The temporary lab is removed.

### Keep the same identities across launches

Choose two **new** directories outside the checkout. Their parent directories must
exist. To rehearse offline custody, put the CA directory on removable storage.
The following example creates two sibling directories for a local exercise.

```fish
.venv/bin/python -m hookpraman init --state ~/hp-state --offline ~/hp-ca
.venv/bin/python -m hookpraman console --state ~/hp-state
```

Supply two distinct, long passphrases (at least 14 characters) at the private prompts.
Run both commands with terminal input and output attached. The lab stops if
it cannot hide passphrase input. Do not pipe passwords to these commands.
Disconnect the CA folder after provisioning. Stop the console and rerun the second
command with only the service passphrase. The original outbox, certificates, version
checks and register survive. Browser codes change on each launch. Use one supervisor
per folder. Never share these folders, passwords or codes.

**Keep the databases together.** This revision creates matching checkpoints
in `register.db` and `versions.db` during setup. A missing, empty or mismatched
database stops the lab. A disconnected browser shows the last known status
until it can read the pair again. Stop the services and recover the original
current files together. Never create an empty replacement, edit a checkpoint
or mix backups. Restoring both databases to the same earlier moment can still
undo updates and revocations.

**Upgrading from an earlier lab.** Older folders without checkpoints cannot
prove that their histories match. Keep those folders intact. Use their original
revision for inspection within its validity period. To test this revision,
start a separate exercise with new paths. There is no in-place migration.

**Lifetime.** The lab issues one-day CRLs and TLS certificates. The stored exercise
therefore runs for up to 24 hours, subject to the local clock. Expired trust data
stops verification. There is no automatic renewal. Start a new exercise with two new
paths, retaining any prior state separately. Never reset the version database to
accept an older list. This is a Linux demonstration for a trusted local user.

## Verify a release candidate

From the root of a clean Git checkout on Linux, run this command in Fish or Bash.
Use Python 3.12 or newer with venv, pip, access to the package index and a
temporary directory that permits execution.

```fish
python -I tools/verify_release.py
```

The script checks the MIT header and package metadata, exports the exact Git
commit into a temporary directory, installs the package in a new environment,
then runs dependency checks, Ruff, the test suite and all five terminal demos.
It repeats recovery for the desk alone and the register alone. The seven
runs produce 38 measured rows.
Uncommitted changes or untracked files stop the run. Ignored files such as an
existing `.venv` are excluded from the archive. Persistent lab folders are never
needed. The temporary environment and test records are removed on exit.

A successful run prints JSON with the commit, tree, Linux distribution ID,
Python and package versions, test counts and checks. The `observations` section
contains the measured rows from each demo. Keep this output with the
release under review. To save it, redirect standard output to a new file outside
the checkout. Progress goes to standard error. A failure names the step to
repeat using the commands below. A local run covers only that installation.
Check the branch and pull request runs separately for the same revision.

The release command rejects skips. GitHub Actions and local
`python -m pytest -q --require-integration` also require explicit passes for
HTTPS delivery, restart, live revocation, partial CRL refresh, both user roles
and terminal recovery. The mandatory storage tests also cover mismatched
histories, a missing live register, concurrent retries and failed commits.
For a focused local test, omit the flag.

### Compare another installation

Keep a trusted JSON report from the selected candidate outside the repository.
To compare a second clean checkout of that revision, use the actual path to
the report. The example assumes the file is one directory above the checkout.

```fish
python -I tools/verify_release.py --compare ../reference.json
```

The comparison checks the full commit and tree before installation. If a
local mirror has a different commit for the same tree, the supplied report
can identify the published commit in `provenance.branch_commit`. Verify that
mapping independently before using it. The script then compares the pass
and skip counts, checks and every measured row. The OS and package versions
can differ. The comparison uses a local reference and cannot authenticate
its source. A mismatch exits unsuccessfully without printing a success report.

Use `--fish` to run each installed demo through Fish without loading shell
configuration. For a **CachyOS** rehearsal in Fish, use the stricter command
below. Choose a new output filename. Fish's `>?` refuses to overwrite a file.

```fish
python -I tools/verify_release.py --cachyos-fish --compare ../reference.json >? ../target.json
```

Check the exit status before using the output. A failed command can leave
an empty file. A successful target report includes `os` set to `cachyos`,
the actual `demo_shell` version and `reference_matched` set to true. These
fields describe the running environment. They cannot identify the computer.

### Read the measured results

To repeat a single experiment, add `--json` to any of the five demo commands.
For example, run `.venv/bin/python -m hookpraman restart-demo --json`.
The terminal and JSON views use the same observations. In the release JSON,
look under `observations` for these results.

| Experiment | What to compare |
| --- | --- |
| `demo` and `https-demo` | The final `sent` value is 41. Its decision is `retry`, but `register.sequence` is 42 and `register.count` is 2. |
| `restart-demo` | A lost reply and a restart both show one write. The restart has no delivery, so `sent` is null. After 42, the retry, sequence 43 reusing the ID of 41 and late 40 all leave two writes. |
| `restart-desk` and `restart-register` | The second row names the single worker replaced. The other five decisions and all six register snapshots match `restart-demo`. |
| `attacks` | Compare each expected reason with the observed reason. Check that the **separate** register stays at 41 with one write for all eight cases. |
| `orders` | Every row records the arrival order, each final sequence and both write counts. The register writes only when the arriving sequence exceeds every earlier one. |

A missing row fails the experiment in JSON mode. The output excludes access
codes, keys, event bodies and raw test logs. It records observations on the
machine running the command. It cannot certify a different installation.

## Reproduce the checks

```fish
.venv/bin/python -m hookpraman demo
.venv/bin/python -m hookpraman restart-demo
.venv/bin/python -m hookpraman restart-demo --only desk
.venv/bin/python -m hookpraman restart-demo --only register
.venv/bin/python -m hookpraman attacks
.venv/bin/python -m hookpraman orders
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
.venv/bin/ruff format --check .
```

- **restart-demo** discards the first successful HTTPS response before the desk
  reads it. It stops and restarts both processes, sends 42, retries 41 and checks
  that a conflicting ID and an unseen 40 are rejected. With `--only desk` or
  `--only register`, the other process remains up. Each experiment checks
  the process IDs and ends with two committed rows.
- **demo** reopens SQLite before each delivery and re-encrypts the original signed event.
- **https-demo** starts the two services, checks their health, requires publisher
  authorisation and verifies 41, 42, 41 with real TLS connections.
- **attacks** seeds a valid snapshot and checks eight rejection cases in the receiver.
  A wrong reason or a state change fails the command. Detailed reasons stay in the local experiment and its checks panel.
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
| `observations.py` | Limited delivery and rejection results for terminal, JSON and browser views |
| `custody.py`, `services.py` | Encrypted keys and outbox, CRL versions, process supervision |
| `storage.py` | Paired SQLite transactions and checks for missing or inconsistent files |
| `console.py`, `web/` | Local web views, role checks and read-only history |

## Configuration and limits

The fictional identities, fixed asset grant and snapshots live in `lab.py`,
`services.py` and `fixtures.py`. Use synthetic data only. The local console binds
plain HTTP to 127.0.0.1. Both service connections use verified HTTPS. Never forward
the browser port or expose the lab to a network. The two roles model decisions on
one trusted computer. They share a supervisor and OS account.

See the [protocol and trust model](docs/protocol.md), [test evidence](docs/evidence.md)
and [implementation checklist](CHECKLIST.md). This project uses Python cryptography,
FastAPI, Pydantic, Uvicorn, HTTPX and SQLite. Source is released under the [MIT licence](LICENSE).
