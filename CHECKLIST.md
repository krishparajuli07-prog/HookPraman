# HookPraman implementation checklist

Check off a result only after reproducing it. The eight categories follow the work plan.
An early prototype can exercise a later category before the whole milestone is finished.
See the [progress tracker](https://github.com/krishparajuli07-prog/HookPraman/issues/1) for the latest dated update.

## 1. Foundations and event design

- [x] Document actors, event schema and expected 41, 42, 41 results.
- [x] Package the local lab, include an MIT licence and run the Linux smoke tests.
- [ ] Repeat the setup on the target CachyOS laptop in Fish.

## 2. PKI and key management

- [x] Generate a root, issuer and role-specific leaves. Check paths, roles and CRLs.
- [x] Protect temporary TLS keys, test revocation and accept a replacement signing key.
- [x] Provision persistent encrypted application keys with a separate, detachable CA directory.
- [x] Persist signed CRLs and protect against an older, still-valid list replacing a newer one.

## 3. Signatures and confidentiality

- [x] Sign exact bytes and bind the signer certificate.
- [x] Verify the recipient and encrypt with X25519, HKDF-SHA256 and AES-256-GCM.
- [x] Reject altered headers, ciphertext, signature, content and wrong keys.

## 4. Webhook delivery and storage

- [x] Exchange updates over verified loopback HTTPS between two FastAPI applications.
- [x] Check grants, reject old or conflicting updates and commit retries only once.
- [x] Reopen the database and verify the prior receipt with the original keys.
- [x] Restart separate service processes using the same provisioned identities and stored events.

## 5. Security experiments and recovery

- [x] Run the five mandatory experiments and check the actual rejection reason and state.
- [x] Exercise key replacement, concurrency, issuer revocation and forced rollback.
- [x] Repeat the lost-reply experiment with an actual service process restart.

## 6. User interface and continuous integration

- [x] Provide terminal demonstrations and a CI workflow with a mandatory HTTPS test.
- [x] Build the repair desk and the read-only manager view.
- [x] Record a passing hosted GitHub Actions run. [Run #1](https://github.com/krishparajuli07-prog/HookPraman/actions/runs/50820333988) passed all 49 tests.

## 7. Evaluation and report

- [x] Run all six orders and compare the simulated baseline with the tested receiver.
- [ ] Repeat on the release version and write the report within 2,500 words.

## 8. Release and demonstration

- [ ] Verify a clean checkout of the published repository and record the release commit.
- [ ] Record the two-user workflow, test attacker, rejections and recovery.
- [ ] Check repository and video links against the final report.
