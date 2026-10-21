# Initial onchain-v2 campaign

The worker key path passed all **39/39** SMEW → SMA assertions. A subsequent
central-runtime restart exposed a deployment defect: the non-root Anvil process
could not write its root-owned state volume, so the chain was not persisted.
The service correctly refused to release keys against the missing chain.
This campaign therefore does **not** establish central-runtime persistence.

The old root/bootstrap/IPFS volumes were initially retained read-only. The
subsequent user decision explicitly removed persistence altogether: Anvil is
again ephemeral and worker roots live only in the key-service process RAM.
The dedicated test worker was deleted; `cleanup.json` confirms disappearance.
The separate [memory-only campaign](../chapter7-onchain-key-service-20261021-final/README.md)
records the replacement deployment, deletion of the obsolete state volumes,
new cloud results and final shutdown. This historical result must not be used
as evidence of the memory-only profile's validation.

`smew-run-01/result.json` preserves the successful original key-path result;
`restart-first-attempt.json` records the failed additional restart check.
