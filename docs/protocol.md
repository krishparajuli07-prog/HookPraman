# Repair event protocol, version 1

## Actors and trust

One provider assigns increasing numbers to full snapshots for each college laptop.
A full snapshot allows a newer status to arrive even if an intermediate delivery was lost.
The college keeps its own binding between provider, technician and asset.

```mermaid
flowchart TD
    R["Local root CA"] --> I["Issuing CA"]
    I --> T["Technician · Ed25519"]
    I --> M["Asset manager · read only"]
    I --> K["Register · X25519"]
    I --> S["Separate TLS keys"]
    T --> P["Repair desk"]
    P -->|"Signed and encrypted HTTPS POST"| V["College verifier"]
    K --> V
    V -->|"Authorised and newer"| D["SQLite snapshots"]
    V -->|"Retry"| A["Prior receipt"]
    V -->|"Invalid or stale"| X["No change"]
```

The lab generates its own root and issuer. Both use P-256 ECDSA with SHA-256.
The root allows one subordinate CA. The issuing CA allows none. Public trust is configured
separately from the envelope. The live application roles use a URI subject alternative
name with role, organisation and member, a role-specific extended key usage, basic
constraints and a restricted key usage. For example, the authorised identity is
`urn:hookpraman:v1:technician:repair-demo:tech-01`. The common name is informational.

The receiver uses the cryptography path verifier with a local trust store. It checks the
exact three-certificate path, current validity, CA profiles, leaf role, usage, name and key
type. It checks issuer names, signatures, time windows and serial numbers on the two local
certificate revocation lists. A missing or stale list stops acceptance. The demo replaces
the in-memory CRL to simulate a compromise, rejects a revoked retry and tests a fresh key
for the same technician continuing the sequence. The issuer is a local fixture. There is
no live enrolment authority or remote revocation service.

## Event contract

```json
{
  "event_id": "d529acf6-4d99-4664-b241-000000000041",
  "college": "college-demo",
  "provider": "repair-demo",
  "technician": "tech-01",
  "asset": "L-07",
  "sequence": 41,
  "status": "available",
  "notes": "Fictional service detail"
}
```

Use a new lower-case UUIDv4 for a new event. Fixed test IDs make the examples repeatable.
Identifiers use 1 to 48 ASCII letters, digits, underscores or hyphens and start with a
letter or digit. Sequence values are positive signed 64-bit integers. Allowed statuses
are `under_repair`, `available` and `out_of_service`. Notes contain at most 1,024 characters.
Event data is UTF-8 JSON up to 8,192 bytes. Unknown or duplicate fields fail validation.
The formatted example shows the fields. Even a whitespace change to signed bytes requires
a new signature.

## Sending and receiving

1. The technician signs a protocol label, the SHA-256 certificate fingerprint and the
   exact event bytes with Ed25519. Binding the certificate prevents substituting a newly
   issued certificate for the same key. Store and reuse the original signed artifact on
   a retry. Signing gives evidence of key use, with attribution subject to key custody.
2. The sender verifies the college receiver certificate, creates a fresh ephemeral X25519
   key and uses HKDF-SHA256 to derive a 32-byte AES key with protocol-specific context.
   AES-256-GCM encrypts the certificate, signature and event. The route and complete
   header are additional authenticated data. The public-key operation establishes a
   short secret and symmetric encryption handles the full payload with authentication.
3. The college authenticates the encrypted envelope before taking a database lock.
   Once SQLite grants the writer lock, the receiver reads the current revocation lists,
   samples the clock, validates its own identity and the signer, verifies the exact bytes
   and checks the college and asset grant. A retry goes through the same checks.
4. The same transaction checks receipts. An existing provider, college and event ID
   with matching SHA-256 event digest returns its earlier outcome. A different digest
   under the same ID is a conflict. For a new ID the sequence must exceed the highest
   stored value for that provider, college and asset. One committed row stores the event
   ID, status, sequence, digest, signer fingerprint and outcome. The row with the highest
   sequence is the current snapshot. Notes and private keys are excluded.

## Local integration

`GET /health` returns liveness. `POST /webhooks/repairs` takes
`application/octet-stream`. The binary header is the four bytes `HPR1`, the 32-byte
recipient certificate fingerprint, a 32-byte ephemeral public key and a 12-byte nonce.
The remaining bytes contain GCM ciphertext and a 16-byte tag. The decrypted body starts
with a two-byte big-endian certificate length, followed by DER certificate bytes, a
64-byte signature and the JSON event. See `envelope.py` for the literal domain labels.

For a valid POST the receiver returns HTTP 200 with the event ID, original sequence,
outcome `accepted` and delivery `new` or `retry`. Retrieve the current asset status
separately. A retry for 41 can succeed while 42 remains current. The service returns 400
for invalid deliveries, 413 for excessive size, 415 for a wrong media type and 503 for
storage failure. It omits detailed validation failures from HTTP responses.

The publisher exposes `POST /demo/{sequence}` to a local driver with a
per-launch bearer secret. The original `https-demo` uses an in-memory pair and
temporary TLS files. In `console` and `restart-demo` each service runs in a
separate spawned process. The supervisor keeps a loopback socket bound for
each service, passes a copy to its worker and waits for HTTPS health responses.
Replacing a worker preserves the address used by its peer. Each spawned
worker listens on a one-way control pipe. The supervisor closes the desk
writer first, joins the desk, then closes the register writer and joins the
register. This avoids named semaphores for shutdown. Each client trusts
only the provisioned TLS leaf for that service and checks the IP SAN. TLS
certificates last one day. The application CRL checks apply to message and
console identities. They do not perform TLS revocation checking.

The lost-reply experiment drops the first successful register response once
per initial desk, after commit. The supervisor can replace either worker
independently or both in sequence. Replacing the desk also changes its bearer
secret and tests that the previous one receives HTTP 403. Replacing only the
register exercises the existing desk and its HTTPS client. The experiment
submits no deliveries during replacement. It measures controlled restarts,
without claiming continuous availability or recovery from a power cut.

## Stored identities and revocation

Provisioning creates separate mode-0700 directories. The offline one contains
both CA keys. Only public CA certificates and signed lists cross into runtime.
The runtime tree holds encrypted signing, manager, recipient and TLS keys.
Both directories are needed at creation. Services can restart with the CA
directory disconnected. The administrator is responsible for keeping it offline.

The persistent CLI derives separate service and administrator secrets using
scrypt (N = 65536, r = 8, p = 1, 16 random salt bytes per password). The
interactive commands require a terminal. A warning that hidden input is
unavailable terminates the prompt before the visible-input fallback.
HKDF-SHA256
labels separate role secrets, PKCS#8 passwords and the outbox key. The library
encrypts each PKCS#8 private key. Mode-0600 files are created exclusively.
Key loading checks ownership, permissions and correspondence with the local
certificate. AES-GCM protects the original signed outbox, with the fixture number
bound as additional data. Retrying restores and verifies the original bytes,
then seals them in a fresh delivery envelope.

The version database records the highest signed CRL number and digest
seen for each CA fingerprint. The lab requires full, numbered CRLs. It verifies
issuer, signature and freshness before accepting an advance. An older number
or a different list under an existing number fails closed. A newly learned
revocation persists even if the leaf subsequently fails.

A request waiting for the register lock cannot rely on a trust decision it
made before waiting. The register refreshes trust inside the receipt transaction.
This orders the decision against concurrent updates to the remembered CRL
versions. A file published after that refresh is evaluated on the next refresh.
The desk and console also refresh trust for their own operations.

The two lists can arrive at different times. While holding the SQLite writer
lock, the store checks each list independently and commits every valid advance
before reporting a policy refusal, including a list error. A missing, stale or conflicting companion list
blocks verification of the pair. Restoring the companion cannot make a previous
version of the other list acceptable again. Database failure still aborts the
transaction and stops verification. A missing version database requires recovery.
Protect the database and public trust store together.

## Detecting a partial restore

A database that opens successfully can still be the wrong copy. If a register
backup ends at 41, it can present a faulty laptop as available. If an older
version database accompanies an older signed list, it can hide a revocation.

During initial provisioning, both databases receive the same random 32-byte
generation marker. Each persistent operation opens existing owner-only files
and attaches the version database to the register. A transaction compares
the two markers before using the data. Reads of the history use read-only
connections to both files. Writers use `BEGIN IMMEDIATE`. A new receipt or a
CRL version advance replaces both markers inside that transaction. If either
update fails, the transaction rolls back. A retry with unchanged trust data
leaves both databases untouched.

This lab requires local disk files and SQLite's DELETE journal mode for
multi-file commits. It refuses WAL mode, missing checkpoints and mismatched
generations. Standalone experiments still create isolated disposable registers.
The markers detect accidental mixing of files from different generations.
They are public consistency metadata, with no protection against someone
who can edit the database contents or restore a matching older pair.

## Browser console

The local HTTP console accepts only the loopback host and denies cross-origin
requests. A short-lived role code stays in browser memory. Each request checks
the code and current certificate trust. The supervisor checks both private keys
before issuing codes. This models local roles, with no external identity provider.

| Operation | Access | Output |
| --- | --- | --- |
| `GET /api/state` | Both | Identity and a read-only projection of accepted events |
| `POST /api/send/{number}` | Desk | Receipt for 40, 41 or 42, or a generic refusal |
| `POST /api/checks` | Desk | Eight isolated results with expected reason, observed reason and register snapshot |

The browser never receives the service token, signed artifact, notes or key
material. A manager request to send or launch checks gets HTTP 403. Unauthenticated
state requests get HTTP 401. An unknown receipt is distinct from a rejected event.
After a lost reply check the register and retry the original event. Storage
errors during state retrieval return HTTP 503 without a history. The browser
labels the previously displayed result as offline until a successful refresh.

## Threat model and remaining limits

An outsider may observe, delay, replay or edit deliveries. An enrolled technician may
claim another technician's ID. No protocol step can tell whether an authorised technician
has truthfully diagnosed a laptop. A compromised signing key can issue a falsely high
sequence until revocation takes effect. Full snapshots have no independent freshness
deadline, so a delayed first event on an empty register remains possible.

This is a teaching protocol without external security review. It trusts the
local clock, administrator, role bindings, host and databases. All processes
share a local user account. The supervisor can derive all runtime role secrets.
Rollback protection assumes the locally recorded CRL versions remain intact.
Restoring both databases together can reverse a version record and a
register entry even if the rest of the host is unchanged. Certificate renewal, a network CRL publisher and production
enrolment are outside this one-day exercise. Compromise of the
static recipient secret can expose captured historic envelopes. The database stores a
digest and fingerprint, which alone cannot reproduce a signature for independent audit.
Keep the signed artifact separately when designing protected long-term evidence retention.

## Technical references

- [X.509 path validation](https://cryptography.io/en/latest/x509/verification/)
- [X.509 certificate and CRL APIs](https://cryptography.io/en/latest/x509/reference/)
- [Ed25519 signatures](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
- [X25519 and HKDF](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/)
- [Authenticated encryption](https://cryptography.io/en/latest/hazmat/primitives/aead/)
