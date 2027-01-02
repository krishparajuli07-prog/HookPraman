# Local verification record

Initial Linux lab run, 21 December 2026. Python 3.12.16, cryptography 51.0.1,
FastAPI 0.168.3, pytest 9.2.0 and Ruff 0.17.8. Reproduce from the README.
Tests use synthetic records and temporary databases. The target CachyOS computer still needs a separate check.

[GitHub Actions run #1](https://github.com/krishparajuli07-prog/HookPraman/actions/runs/50820333988) tested [revision a47116e](https://github.com/krishparajuli07-prog/HookPraman/commit/a47116e2028a0867320c8d62f9ebe84a6f2c0998) on Ubuntu with Python 3.12. All 49 tests passed. Ruff, dependency checks, the HTTPS demonstration, eight rejection cases and six arrival orders also passed. The HTTPS retry kept update 42 current with two writes.

## Delivery and rejection

The HTTPS experiment accepted 41 and 42. The subsequent retry of 41 returned its
earlier outcome. The college still showed 42, out of service, with two accepted rows.

The attack experiment instead starts with one accepted row at 41, available.
Every row below left the sequence, status and accepted count unchanged.

| Local input | Expected reason | Observed reason |
| --- | --- | --- |
| Change signed status, encrypt again | invalid_signature | invalid_signature |
| Change only signature, encrypt again | invalid_signature | invalid_signature |
| Revoke technician before first delivery of 42 | revoked_certificate | revoked_certificate |
| Issue from a second test root | untrusted_chain | untrusted_chain |
| Enrolled tech-02 claims tech-01 | identity_mismatch | identity_mismatch |
| Corrupt encrypted delivery | invalid_encryption | invalid_encryption |
| Manager tries to sign a repair | wrong_role | wrong_role |
| Deliver unseen 40 after 41 | stale_sequence | stale_sequence |

The first two cases use valid new encryption so that they reach signature
verification. The encrypted-message test fails earlier. Raw test inputs never
need to be printed by the server.

## Six arrival orders

Each trial starts with a new database. All three IDs differ and all three snapshots
are authentic. The ID-only baseline is an in-memory simulation. The sequence-aware
column uses the application verifier and SQLite. A write means one accepted snapshot.

| Order | ID-only final | Writes | ID and sequence final | Writes |
| --- | ---: | ---: | ---: | ---: |
| 40, 41, 42 | 42 | 3 | 42 | 3 |
| 40, 42, 41 | 41 | 3 | 42 | 2 |
| 41, 40, 42 | 42 | 3 | 42 | 2 |
| 41, 42, 40 | 40 | 3 | 42 | 2 |
| 42, 40, 41 | 41 | 3 | 42 | 1 |
| 42, 41, 40 | 40 | 3 | 42 | 1 |

The prediction was 2/6 versus 6/6 correct final states. The measured results
matched. The ID-only baseline ends on whatever arrives last. The sequence
rule keeps the highest authorised snapshot. This small exhaustive case tests
ordering of three complete messages, without estimating real-world attack rates.

## Recovery and two-user verification, 27 December 2026

The Linux test environment used Python 3.12, cryptography 51.0.1, FastAPI 0.168.5,
HTTPX 0.29.0 and Uvicorn 0.58.0. All 61 tests passed locally. The target CachyOS
laptop still needs its own run. The following experiments use fictional records.

| Check | Observed result | What the result establishes |
| --- | --- | --- |
| Encrypted custody | Wrong role secret, loose permissions, a symbolic link and modified outbox all failed | A restart must load the intended protected key and signed artifact |
| CRL version | New revocation persisted even on rejection. Older and same-number conflicting lists failed | A previously observed revocation cannot be removed by replaying the old list alone |
| Trust profile | An enrolled technician certificate with key agreement usage was refused | The expected identity and role alone do not authorise signing |
| Process recovery | The desk lost the first HTTPS response. The register had 41 and one write | Missing acknowledgement does not mean missing commit |
| After restart | 42 was new. Retrying 41 returned its earlier outcome. Current 42, two writes | Reloaded credentials, event bytes and SQLite state agree across both process lifetimes |
| Conflicts | Changed event under ID 41 and unseen 40 were refused | Neither a conflicting ID nor a stale snapshot can replace 42 |
| Role boundary | The manager could read two accepted rows. Both POST operations returned 403 | The server enforces the read-only role independently of visible controls |
| Terminal | Two launches stopped cleanly with Ctrl+C and returned new, then retry for 41 | Stopping the supervisor and opening the same protected state retains the receipt |

Run `python -m hookpraman restart-demo` and `python -m pytest -q` from the installed
environment. The reply loss is deliberate fault injection in the publisher's HTTP
response hook. Both processes stop cleanly. This experiment does not model sudden
power loss or replacement of the entire host filesystem.

## Partial revocation updates and release checks, 29 December 2026

On Debian with Python 3.12.16, the original 61 tests passed at
[ca4ad79](https://github.com/krishparajuli07-prog/HookPraman/commit/ca4ad793e9437c9ea8a9785280b5318ce6f3f237).
Six new regression cases then exposed a gap. A valid newer revocation could be
forgotten if the other authority's list failed in the same refresh.

| Synthetic check | Observed after the change |
| --- | --- |
| Root advances while issuer list is missing, expired or conflicting | All three refreshes refused. Reopening with the original pair returned `crl_rollback` |
| Issuer advances while root list is missing, expired or conflicting | All three refreshes refused. Reopening with the original pair returned `crl_rollback` |
| Restore the newer list and its valid companion | The revoked issuer or technician remained blocked in all six cases |
| Live HTTPS desk after accepting 41 | Retrying 41 during a partial refresh and sending 42 with the original lists each returned 409. Restoring the revocation also refused 42. One write throughout |

Run `python -m pytest -q tests/test_custody.py tests/test_services.py` from the
installed development environment. These tests assume the version database
survives. They do not simulate restoring a full machine backup.

The [release rehearsal](../tools/verify_release.py) refused a dirty checkout.
As a negative control in a disposable test copy, skipping the HTTPS delivery test
produced seven passes, one skip and exit code 1. Selecting only a passing unit
test with integration enforcement also returned 1. For the full run, compare
the JSON commit and tree with the [progress tracker](https://github.com/krishparajuli07-prog/HookPraman/issues/1).

## Terminal recovery and measured results, 31 December 2026

Three new negative tests failed on the previous CLI. Without a controlling
terminal, both interactive commands attempted an input fallback. The test
provided no passwords. A separate warning probe showed that a prompt could
continue after losing echo protection. All three tests now stop before input
and leave both lab directories absent.

The terminal integration test provisioned a synthetic lab with echo disabled,
detached the CA directory, accepted 41 and stopped both services. On reopening,
the old desk and manager codes returned 401. The new manager could read the
register but a write returned 403. After 42, the receipt for 41 matched the
original except for the retry flag. The manager's two rows were unchanged
after the retry and late 40.

The independent lost-reply test records a different sequence of operations.
Use `python -m hookpraman restart-demo --json` to inspect all six observations.

| Step | Current sequence | Committed writes |
| --- | ---: | ---: |
| 41 accepted, reply discarded | 41 | 1 |
| Both HTTPS processes restarted | 41 | 1 |
| 42 accepted | 42 | 2 |
| 41 recognised as a retry | 42 | 2 |
| 43 reusing the event ID of 41 rejected | 42 | 2 |
| Unseen 40 rejected | 42 | 2 |

A local headless Chromium check exercised both roles at desktop width and
checked the layout at 390 and 360 pixels. Each rejection displayed its own
measured test state, available at 41 with one write. The live manager view
remained out of service at 42 with two writes. Signing out cleared the results.
The browser check is separate from pytest. Neither check establishes that the
target CachyOS laptop has run this revision.

### Worker shutdown

[Branch run 10](https://github.com/krishparajuli07-prog/HookPraman/actions/runs/52996184369)
and [PR run 11](https://github.com/krishparajuli07-prog/HookPraman/actions/runs/52996190664)
passed 77 tests but each raised 12 multiprocessing cleanup warnings. The warnings
indicated possible semaphore leaks. They did not establish an actual leak.
The supervisor now closes a dedicated pipe for each worker. The mandatory
`test_supervisor_error_stops_workers` raises a controlled exception after 41,
checks that both workers have left the active child list and reads back the
committed state. Run `python -m pytest -q -W error tests/test_services.py tests/test_terminal.py`
to check shutdown with warnings treated as errors.

## Partial restore and live storage loss, 1 January 2027

A local Debian run of the source suite passed 87 tests with integration
enforcement and warnings treated as errors. Reproduce the storage cases with
`python -m pytest -q tests/test_checkpoint.py` in an installed checkout.
The first three probes reproduced failures on the earlier tree at
[26587ba](https://github.com/krishparajuli07-prog/HookPraman/commit/26587bae6aa33a3ef1ce11e189496a3567a407db).

| Probe on synthetic state | Earlier behaviour | Result with paired checkpoints |
| --- | --- | --- |
| Restore the register saved at 41 after committing 42 | Services started with stale history | Startup stopped before either worker launched. Restoring the current file allowed a retry of 41 with 42 current and two writes. |
| Restore the old issuer list and its version database after revocation | The earlier database passed the trust refresh | A mismatched pair failed. With the current database back, the old list failed as a rollback. |
| Remove the live register between requests | Reading state recreated the file | The state read failed. The desk and manager returned 503 and no file was created. Restoring the file retained both rows. |

An additional test aborted the second marker update during delivery of 42.
The desk received no receipt. The register still held only 41. After removing
the simulated failure, 42 committed as new. Two concurrent HTTPS deliveries
of 41 produced one new row and one retry. Neither a further retry nor a late
40 changed the database bytes. Read-only queries could write to neither file.

Both file positions were tested with a second hard link, a symbolic link,
overly broad permissions, a missing marker and WAL mode. All stopped the
operation. These checks do not simulate power loss, a malicious administrator
or rollback of both matching files. See [recovery limits](protocol.md#detecting-a-partial-restore).

In a separate Chromium 158 session, the desk and read-only manager displayed
the same two committed rows. With the register file unavailable, both tabs
showed “Offline · Last known state” at 42. A send produced “Receipt unavailable”.
After the original file returned, the manager went live and retrying 41
preserved 42 with two writes. The eight isolated checks each displayed 41
and one write. Both views fit widths of 1366, 390 and 360 pixels.

## Trust during a write and independent restarts, 2 January 2027

The local Debian source suite passed 112 tests with warnings treated as
errors and required integration checks enabled. Ruff lint and formatting
passed. Run `python -m pytest -q -W error --require-integration` from an
installed checkout.

### Trust at the writer lock

Six regression tests failed against the code at
[1681d04](https://github.com/krishparajuli07-prog/HookPraman/commit/1681d04a8231ae521766196b71afff796c4b583d).
Four inserted a signed revocation just before the register obtained its
writer lock. One advanced the clock across the list expiry at that boundary.
The sixth kept the same desk running after one simulated lost reply.

| Controlled condition | Earlier outcome | Observed after the change |
| --- | --- | --- |
| Revoke the technician or issuer while 41 waits | Returned the previous receipt | Both retries refused as `revoked_certificate` |
| Revoke the technician or issuer while 42 waits | Accepted a new write | Both writes refused as `revoked_certificate` |
| Advance the verifier clock by two days while 41 waits | Returned the previous receipt | Refused as `stale_crl` |
| Keep the same desk after losing the reply for 41 | Sending 42 also returned 502 | 42 succeeded, then 41 returned its original receipt |

Every refusal in the first five cases left 41 available with one row.
Separate cases learned a newer CRL during a refused delivery. A revoked
signer, late sequence or missing companion list all kept the newer version.
Restoring the old list then failed with `crl_rollback`. These are deterministic
tests of the ordering of operations, independent of thread scheduling.

### Three recovery runs

Run `python -m hookpraman restart-demo`, then repeat with `--only register`
and `--only desk`. Each run starts in a separate temporary folder.

| Workers replaced | State after lost reply and replacement | After 42 and the retry of 41 | Conflicting 43 and late 40 |
| --- | --- | --- | --- |
| Both | 41, one write | 42, two writes | Both refused, 42 unchanged |
| Register only | 41, one write | 42, two writes | Both refused, 42 unchanged |
| Desk only | 41, one write | 42, two writes | Both refused, 42 unchanged |

Each run verified which process IDs changed. A replacement desk refused
the prior authorisation with 403. A surviving desk received the next reply
through the same register address. No process IDs or authorisation values
are included in the JSON results.

In a separate local Chromium 158 check, both views showed 42 after the retry
and late delivery. The eight isolated cases each showed 41 and one write.
Both tabs labelled the last known state during a simulated register outage
and recovered with two writes. The views fit widths of 1366, 390 and 360
pixels. The CachyOS-only release check refused the Debian host and produced
no JSON. The target installation remains unverified.
