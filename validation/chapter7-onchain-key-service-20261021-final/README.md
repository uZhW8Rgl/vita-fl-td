# Memory-only attested key-service cloud experiment

Current profile: independent random root per worker in process RAM only. No service
root files or volume; no Anvil state persistence. Admission contract deployment
runs through the existing Foundry starter. Worker ciphertext remains on the
worker's volume and can only be restored while the same key-service process
still holds its root.

The measured run uses SMEW → sustainability-measurement-agent → vita-fl-td.
It covers initialization, worker process restart, worker CVM restart, replacement
image rejection, a replacement image claiming the original hash, and return to
the original image. Independent observation quotes are verified separately from
the admission's actual on-chain DCAP appraisal.

The local Anvil integration additionally verifies service-process restart:
restoration of an admitted identity is denied and no replacement root is created.
This behavior is intentional. The cloud campaign does not claim recovery after
service or Anvil restart.

The cloud run passed **39/39 assertions**, with SMA/SMEW exit code 0. SMA
reported 240.6 seconds. Genuine quoted observations cover all six cases in
`smew-run-01/observations.jsonl`; the corresponding evidence files retain the
hardware quote, event log and measured manifest for independent verification.
Both the replacement and forged-original-hash requests returned explicit HTTP
403 while the old sealed ciphertext remained readable and unchanged. Returning
to the original image restored the same RSA, action, Sello and AIR identities
and decrypted the prior RSA ciphertext.

`runtime-profile.json` records the verified deployed configuration;
`obsolete-volume-cleanup.json` confirms deletion of all eight superseded state
volumes. `local-validation.json` records tests of deliberate root loss after a
service restart. `cleanup.json` records worker deletion and final runtime stop.
Reproduction requires fresh deployment/grants because Anvil and service roots
are intentionally ephemeral. Source revisions, image digests and full CI are
recorded in `source-provenance.json` and `images.json`.

The superseded persistent-profile run is in the sibling directory without `-final`;
its 39 passing worker checks and failed central persistence check are historical
and do not establish the results of this memory-only configuration.
