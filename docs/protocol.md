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
3. The college checks its configured key and certificate, authenticates the encrypted
   message, validates the signer, verifies the original bytes and checks the college
   and asset grant. Both new and repeated messages pass through these checks.
4. SQLite obtains a writer lock before reading. An existing provider, college and event ID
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

The only publisher endpoint is the temporary lab driver `POST /demo/{sequence}`.
It requires the per-run bearer secret and allows only the two pre-signed examples.
Each TLS server uses a distinct IP-SAN certificate, a temporary mode-0600 encrypted
PKCS#8 key and a process-only random password. The key file is removed after loading.
Clients validate the server address and chain against the lab root. Application-level
revocation checks do not currently extend to the TLS layer.

## Threat model and remaining limits

An outsider may observe, delay, replay or edit deliveries. An enrolled technician may
claim another technician's ID. No protocol step can tell whether an authorised technician
has truthfully diagnosed a laptop. A compromised signing key can issue a falsely high
sequence until revocation takes effect. Full snapshots have no independent freshness
deadline, so a delayed first event on an empty register remains possible.

This is a private teaching protocol and has no external security review. Both services
share a process. The demo trusts its local clock, initial CA material, role bindings,
host and database. It does not resist a full database rollback or an attacker replacing
the local trust store. The demo has no persistent CRL version floor. The temporary TLS
keystore is separate from the planned long-term application keystore. Compromise of the
static recipient secret can expose captured historic envelopes. The database stores a
digest and fingerprint, which alone cannot reproduce a signature for independent audit.
Keep the signed artifact separately when designing protected long-term evidence retention.

## Technical references

- [X.509 path validation](https://cryptography.io/en/latest/x509/verification/)
- [X.509 certificate and CRL APIs](https://cryptography.io/en/latest/x509/reference/)
- [Ed25519 signatures](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
- [X25519 and HKDF](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/)
- [Authenticated encryption](https://cryptography.io/en/latest/hazmat/primitives/aead/)
