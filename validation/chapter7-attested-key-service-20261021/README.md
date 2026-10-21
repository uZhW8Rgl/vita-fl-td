# Independent attested key service: real Phala image replacement

**2026-10-21: PASS — 38/38 assertions; SMA `ok`; SMEW `succeeded`.**
The measured campaign took about 238 seconds (SMEW including SMA overhead:
241 seconds). It used newly created, dedicated Phala hardware and an isolated
local Anvil chain 31337. No mainnet bridge or mainnet transactions were used.

| Case | Observed result |
| --- | --- |
| Original image | RSA, action, Sello and AIR keys available; possession verified |
| Process restart | Same four keys, same sealed bundle, prior RSA ciphertext decryptable |
| CVM restart | New boot/process; same four keys and retained ciphertext decryptable |
| Different image, same app ID | HTTP 403; same encrypted file readable; no runtime keys |
| Different image claiming original Compose hash | HTTP 403; no runtime keys |
| Original image restored | Same four identities and successful prior-ciphertext decryption |

The replacement is the same reviewed probe with a different image marker. Its
forgery operation explicitly claims the approved manifest hash while supplying
its genuine current quote. It retains the original participant credential and
encrypted volume. The experiment tests that the independent broker uses the
authenticated measurement rather than trusting an image's claimed identity.
It does not evaluate arbitrary application exploits.

Every case emits a fresh quote binding its challenge and public observations.
The external driver authenticates it through the production Phala quote verifier,
replays RTMR3, checks app/Compose identities and compares the complete manifest
with the pinned baseline, including provider-added measured startup code.

The broker's independent root stays on the trusted local host. Only allowlist
policy is stored on Anvil. The worker uses the new production broker initializer
and four-key sealed-bundle implementation. The probe signs challenges with all
four keys and checks recovery against a retained RSA ciphertext. It publishes
only public fingerprints and bounded observations, never private keys or the
sealed bundle. This is a key-path evaluation, not a full training/inference run.

## Evidence

- `smew-run-02/result.json`: authoritative driver PASS and all 38 assertions.
- `smew-run-02/*-evidence.json`: six fresh quotes, exact measured manifests and claims.
- `smew-run-02/observations.jsonl`: timestamped, verified observations.
- `smew-run-02/junit.xml` and `run-artifacts.zip`: portable driver result.
- `smew-run-02/reports/*/run.json`: SMA `ok`, workload exit 0.
- `smew-run-02/reports/*/smew.json`: SMEW `succeeded`, exit 0.
- `hardware-policy*.json`: approved platform tuple and its independent provenance.
- `os-verifier-input.json` / `os-verifier-output.json`: official dstack verifier
  recomputation of OS/ACPI measurements and quote/event-log authentication.
- `deployment.json`: same pinned app ID and complete baseline manifest.
- `source-provenance.json` / `reproduction/`: evaluated image revision, workflow
  and driver source. These are new branch results, not thesis revision `0a9fc985`.
- `cleanup.json`: dedicated CVM deleted, temporary local services and tunnel
  removed; the two pre-existing CVMs remain stopped and unchanged.
- `artifact-safety.json`: no test credential or service-root material found in
  files or decompressed ZIP entries.

Phala no longer offered the previously tested OS for new CVMs. This run used
production `dstack-0.5.12`, one vCPU and 2 GiB RAM. The platform tuple was accepted
only after the digest-pinned official local dstack verifier authenticated the
quote and recomputed boot/ACPI measurements using the independently pinned
published OS hash
`8db40cb23008d6213668b5816702d100b37b859a8a5bfd18d938ae3a1b3715bd`.
The checksum-list hash of the downloaded reference matches that pin. The
attested platform's `os_image_is_dev` is false. The original old-OS allowlist
initially denied release as intended (`initial-observation.json`); the successful
preflight appears separately and is not counted as a campaign assertion.

Security observations and timings were recorded. SMA measurement series are
deliberately empty: this campaign makes no energy or power claim. Result status
validation remains enabled, so a workload failure cannot be hidden by SMA exit 0.

## Reproduction

The exact cloud deployment and temporary HTTPS origin have been removed. A new
run needs a new dedicated deployment and service URL; it cannot be repeated
against deleted infrastructure. Keep the independent service root private and
persist the broker's policy chain for normal operation.

1. Start the independent broker/Anvil stack described in `vita-fl/key_service/README.md`.
2. Configure published image pins, broker pins and independently approved platform
   policy in a fresh copy of `config.yaml`. Set `PHALA_CLOUD_API_KEY` and a fresh
   private `VITA_BROKER_PROBE_PRIVATE_KEY` in the environment.
3. Run `python -m vita_fl_td.broker_key_experiment prepare --config CONFIG`.
   This creates only a `chapter7-broker-*` CVM and authorises its exact baseline
   hash on loopback Anvil, recording the canonical manifest.
4. Run the copied `sma.yaml` through SMEW with SMA's `SubprocessRunner`; update
   absolute paths and choose a fresh work directory. `run-smew.py` records the
   actual invocation used here and loads credentials from private local files.
5. Run `python -m vita_fl_td.broker_key_experiment cleanup --config CONFIG` and
   confirm asynchronous deletion before considering cleanup complete.

The first setup invocation returned before its Anvil transaction receipt became
available; the transaction itself succeeded. Its confirmed receipt was checked
and recorded without issuing a second grant. The adapter now polls for the
receipt, covered by a regression test. The first SMEW launch lacked an existing
working directory and stopped before workload execution (`smew-console.log`).
The recorded successful campaign is the fresh `smew-run-02` attempt; these setup
issues are not hidden or counted as passing cloud cases.
