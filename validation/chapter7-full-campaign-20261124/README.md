# System evaluation on 24 November 2026

The complete system suite remains open. SMEW accepted the SMA reports for the
Phala configuration test, the isolated KMS-backed inference restart and the
KMS service-proof rejections. The six-worker training runtime stopped at
deployment setup. The independent component and archive results below have
their own test scopes.

## Fresh Phala tests

- [Configuration](live-configuration/results/result.json) passed all nine
  assertions. The test checked the saved training parameters and confirmed
  rejection of zero, negative, Boolean and over-limit submission deadlines.
- [KMS-backed inference restart](live-kms-inference/result.json) passed all 38
  assertions. The driver stopped and restarted the Worker CVM with the KMS and
  Anvil still running. The restart and release took 50.16 seconds. The
  registered receiver, four public key fingerprints and encrypted bootstrap
  publication remained the same. Two fresh independently verified sessions
  returned identical probabilities for the same ChestMNIST test example and
  carried verified SCITT receipts.
- [KMS service-proof rejection](live-kms-service-proof-retry/service-tamper-tests.json)
  passed six assertions against a freshly attested service response. They
  cover challenge replay and changes to the signed payload, operation, HTTP
  status, measured manifest and signing identity.
- The [cloud component probe](live-cloud-components/results/result.json)
  returned a response from the dedicated Phala Worker. Evidence appraisal
  ended with `AirAuditError` before any component assertion completed.
- The separate on-chain key admission probe reached workload-policy setup.
  The setup command exited with an error twice, including after the gateway
  format was updated. [The retry shutdown record](live-onchain-key-service-retry/shutdown.json)
  confirms that both test VMs stopped. The six cases on admission,
  restarts and image changes remain unexecuted by this probe.
- [Normal six-worker training](live-normal-retry/results/result.json) and
  [early collection](live-early/results/result.json) ended with HTTP 500 on
  training start. The deployed Control API calls `commitRunRoster(address[])`.
  The [read-only RPC diagnostic](device-registry-rpc-diagnostic.json) confirms
  that the deployed DeviceRegistry has no such entry point and the estimate
  reverts. [Partial collection](live-partial/results/result.json),
  [empty collection](live-zero/results/result.json) and
  [aggregator recovery](live-recovery/results/result.json) ended on HTTP 409
  while arming the upload gate after the unsuccessful early-collection run.
  The round and recovery oracles remain unexecuted.

## Component and archive checks

- [Component suite](components-retry/results/result.json) passed all ten
  groups. The underlying pytest, Node and Foundry reports account for 352
  passing component tests including synthetic provider fixtures.
- [Training publication audit](training-audit/results/result.json) passed
  its audit assertion. The [training mutations](training-mutations/results/result.json)
  passed 34 assertions against retained signed evidence.
- [Public replay](archive-replay-public/results/result.json) and
  [owner replay](archive-replay-owner/results/result.json) passed two
  assertions each. The [owner inference mutations](inference-mutations-owner/results/result.json)
  passed 31 assertions against retained evidence, including substitution from
  another authenticated session.
- [Storage reappraisal](storage-audit/results/result.json) passed 21 of
  22 assertions. The retained, attestable test-volume fixture reported the
  same plaintext-model digest under the substituted image. This result is
  scoped to that archive and fixture.

## Cases outstanding

The standard inference, manipulation and security scenarios depend on a valid
trained deployment or a fresh compatible receiver and agent fixture. Live
admission replay and score history require the corresponding fresh six-worker
ledger. The native signed contract matrix needs six compatible attested roles.
The key-continuity, ephemeral lifecycle, workload-substitution,
transport-replay and fault-integrity suites require their dedicated current
test fixtures. The live score-authority, input-provenance and job-context
catalogues require deployment adapters as documented in
[the evaluation guide](../../docs/evaluation-tests.md).

## Execution record

SMEW ran locally as a CLI and started SMA as a child process. SMA supervised
the driver and collected its scenario reports. Resource time-series collection
was disabled for these attempts. The checked-out revisions were
`69e3ed969db01f818e402986f621b32b96e872bd` (SMEW),
`cbcb14309772391556d14d9dd8ab4ebf657fda42` (SMA),
`f9c83515d409cc070a9a8c04b1ccb04feb307765` (VITA-FL) and
`ac7e7150de490a0debca2b4649cb70d39489feb6` (driver). VITA-FL
and the driver also had local source changes. The cloud runs record their
measured deployment identities and image references separately.

Phala initially offered four VM slots and 80 GB in the workspace. The two
explicitly approved stopped Workers were deleted with their volumes. The
observed quota remained unchanged at first. After the three isolated KMS
evaluation CVMs were stopped, Phala reported seven free slots and 140 GB.
The later training attempt had the full six-worker quota.
