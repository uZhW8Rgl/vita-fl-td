# Phala KMS restart and inference

The campaign uses a dedicated inference Worker and one encrypted bootstrap
publication. It runs the usual model preparation, sample-job creation and
verified inference for the same ChestMNIST test sample before and after
stopping and restarting the Worker CVM. The contract runtime and KMS must stay
available across the Worker restart. The driver checks the public identity,
the new key release, the unchanged ledger publication, and the two fresh
attested inference sessions. SMEW runs the driver through SMA.

The Worker image was built successfully from the `kms` branch in
[GitHub Actions run 45223231525](https://github.com/uZhW8Rgl/vita-fl/actions/runs/45223231525).
The image digest is in `platform-verification.json`.

The archived contract runtime started with `dstack-dev-0.5.15` on 23 November
2026. Its Compose hash matched the archived reference. The KMS rejected its
self-appraisal because its configured platform measurements belonged to
`dstack-dev-0.5.9`. The published measurement archive for the current OS
passed hash checks and the pinned dstack verifier confirmed the platform and
quote. `platform-verification.json` records that check alongside the original
verifier input and result in `approved-platform-input.json` and
`approved-platform-verification.json`.

After the owner authorised the update, the old KMS platform tuple was
replaced with the verified 0.5.15 tuple. The existing runtime's own
appraisal succeeded and a fresh service proof passed independent
verification. See `runtime-deployment.json`, `service-policy.json` and
`kms-ready.json`. The inference campaign uses a separate Phala SCITT log
that distributes its public TLS certificate over the authenticated
gateway. See `log-deployment.json`.

The initial Worker attempts exposed an import cycle in the key launcher,
a Python search-path issue in its login shell, and a missing import in
the bootstrap. The corrected code remains in VITA-FL. The measured
Worker configuration uses the pinned image with the narrow start and
bootstrap fixes applied at launch. The trial in `bootstrap-issue.json`
records an authentic KMS release and Worker registration before the
failed bootstrap.

The corrected Worker published the encrypted bootstrap model on the test
ledger. The baseline inference in `attempt-04` stopped during connection
setup. The repeat in `attempt-05` appraised the Worker and reached its
model preparation endpoint. The endpoint returned HTTP 503 because the
archived Worker configuration enables `SCITT_DEVELOPMENT` and the current
SCITT client rejects unverified TLS. The inference scenario requires a
verified SCITT publication for each receipt.

Run `run_smew.py` with `--keys-only` to exercise the same Worker CVM
restart while checking the KMS release, admitted identity, container health
and ledger publication. Use a fresh `--output` directory and the existing
`worker-v2-deployment.json` and `worker-platform-policy.json` inputs. The
runtime hosting the KMS and Anvil must stay running throughout.

SMEW accepted the SMA report for `worker-restart-02`. All 14 checks passed.
The cold restart and new key release took about 50 seconds. The restarted
Worker retained its registered receiver and all four public key fingerprints.
The finalized encrypted bootstrap publication stayed identical. The chain
records one identity admission and three releases across the initial boot
and the two cold restarts. The earlier restart restored the same registration
but hit a report serialization error when writing the receiver key. The
reported scenario exercises startup and key recovery for the bootstrap model.

## Verified inference after the SCITT configuration update

The archived development flag is replaced with `SCITT_DEVELOPMENT=0` in
the measured Worker environment. The Worker and the driver authenticate the
SCITT connection using the configured test log and its public certificate.
The corrected Worker uses the same pinned image and measured launch fixes
with a new application identity. Changing its measured Compose would have
changed the original KMS binding. The isolated `dstack-dev 0.5.15` contract
runtime starts with a new test ledger and keeps it and its KMS running for
the duration of the campaign. The original runtime keeps its previous state.

SMEW accepted the SMA report for `resume-scitt-04`. All 38 checks passed.
Two distinct jobs used the same ChestMNIST sample bytes and the same
published encrypted bootstrap model. The jobs returned identical prediction
probabilities. The client appraised both fresh RA-TLS sessions and verified
the SCITT inclusion receipts (transactions `2.32` and `2.52`) over verified
TLS. The Worker restart and subsequent KMS release took 52.1 seconds. The
four public key fingerprints, registered receiver and finalized publication
remained identical. The run left recovery during an interrupted training
round outside its scope.

The report, inference evidence, receipt bundles and transparent statements
are in `resume-scitt-04`. The earlier follow-up attempts record an obsolete
gateway spelling in the test-driver validator (`resume-scitt-01`), a TLS
listener that was still becoming reachable (`resume-scitt-02`), and a full
local temporary filesystem during receipt export (`resume-scitt-03`). The
passing run checks the measured SCITT configuration, waits for the TLS route
and writes the agent receipts inside the campaign's output directory.
