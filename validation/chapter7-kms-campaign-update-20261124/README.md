# Chapter 7 Phala KMS rollout

The complete system campaign remains open. Phala rejected the measured update
that initializes Terraform before reading existing Worker state. The refusal
came from the Compose provisioning endpoint before the corrected runtime
could start. See the [provider response](provider-rejection.json).

The rollout uses the existing Chapter 7 test application on
`dstack-dev-0.5.15`. The Control API uses attested registration, and both
worker variants use the pinned on-chain KMS. Their measured policies are
derived from the same Terraform template used for provisioning. The role
policies are established before worker admission.

The [rollout record](proposed-update.json) identifies the runtime Compose
hash, the worker image and both policy hashes. The measured startup overlay
applies the reviewed Control API and Terraform sources to the digest-pinned
base image. The Worker image uses the measured launch fixes from the
KMS-backed inference test. The Agent expects this worker image and
authenticates the test SCITT instance with its independently retrieved CA.

The [campaign driver](run_campaign.py) invokes SMEW and SMA and saves each
case in its own directory. SMA collects actual Phala time series through the
authenticated Grafana data source. Credentials stay in the running test
process. The cases that modify training state run serially on separate test
ledgers.

The scripts keep temporary files and dependency caches in `~/tmp/chapter7`
by default. Set `CHAPTER7_TMPDIR` to use a different directory outside the
checkout. The `--output` argument still controls where run reports are saved.

- [Configuration and time-series report](standard-final/configuration/results/result.json)
  passed nine assertions.
- [Component campaign](components/results/result.json) passed the ten local
  component groups. The combined Control API and Phala deployment regression
  run passed 169 tests and 46 subtests. The corrected Terraform module also
  validated with the selected provider, and a local plan showed the physical
  node name and broker-managed key configuration.
- [KMS service-proof rejection](kms-service-proof-final/service-tamper-tests.json)
  passed six assertions against the attested test service.
- [The six-Worker training attempt](standard-final/normal/results/result.json)
  reached provisioning through the updated Control API. The older provider
  sent unsupported placement fields. The replacement provider uses the
  physical node name. The [first status call after migration](modern-provider-readiness.json)
  revealed that the persisted Terraform directory still lacked the newly
  selected provider. The local initialization correction passed its
  regression test. The provider refusal prevented a live run of that
  correction and the remaining system cases.
