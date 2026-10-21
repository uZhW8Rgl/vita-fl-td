# Attested key-service campaign: onchain-v3

The final real Phala run passed **45/45 checks** through SMEW → SMA → vita-fl-td.
See `smew-run-02/result.json`, `junit.xml`, the six freshly quoted observations,
and the SMA report below that directory. Driver execution took 259.095 seconds;
SMEW reported 261.9 seconds including the measurement wrapper. These are security
experiment timings, with no attribution of cloud energy consumption.

The six cases cover initial admission, process restart, CVM restart, replacement
image, a forged original Compose claim from that replacement, and return to the
original image. All four random keys were restored unchanged in the approved
cases. The replacement retained access to the encrypted bundle but received an
authenticated refusal and restored no runtime keys. Each case additionally
checks the service quote independently of the worker's own appraisal.

`service-tamper-tests.json` records **six further successful rejection checks**
against a fresh, independently authenticated genuine service proof: nonce replay,
payload, operation and HTTP-status substitution, a different expected manifest,
and an attacker-signed attempt to bind the real quote to another signer/instance.
Timeouts and terminated checker processes are not accepted as successful refusals.
`service-tamper-reference.json` retains the public reference evidence; freshness
was checked at capture time. Reproduction source is under `reproduction/`.

The evaluated images were published from VITA-FL `959cbeea`; the driver is
`41e943a`. The additional regular-worker packaging fix is `b03ed491`, whose full
CI passed, including its Docker build. Exact digests and workflow links are in
`images.json` and `source-provenance.json`. `local-validation.json` records the
local protocol, contract, Python and existing Node checks separately.

There is no participant preapproval in this profile. The setup transaction
configures the common workload policy. `deployment.json` records it explicitly
as `common_workload_policy_transaction`; the older generic field name
`authorisation_transaction` is retained by the driver for compatibility.
Successful registration determines membership.

The service holds an independent random root per worker only in process RAM.
The worker's four random keys are stored as an encrypted bundle. Anvil and the
service deliberately start fresh in this development profile; the test does not
establish persistence across service restarts. The independent public service
policy was constructed from reviewed deployment bytes before boot. Service
self-appraisal, client appraisal and signed responses use that policy; worker
admission uses the actual DCAP verifier on Anvil 31337.

The first attempt, `smew-run-01`, is an **ERROR with zero completed checks**.
The worker image lacked PyYAML for the new appraiser. Its exact image and service
references are retained under `attempt-01-missing-worker-dependency/`. The final
images install the dependencies and check the appraiser import while building.
An earlier startup diagnostic also detected Phala changing the measured
`allowed_envs` order during an encrypted environment update. The service refused
self-appraisal; the deployment driver was corrected to preserve the provisioned
order. No verification bypass or service-supplied reference was accepted.

`cleanup.json` confirms deletion of this campaign's worker and shutdown of the
existing contract-runtime. The only remaining CVMs are the stopped runtime and
the previously stopped Ollama application. Runtime bootstrap/deployment and
measurement preparation are separate; repeating this campaign requires fresh
settings for the deployed service context and a new worker state path before
running `prepare-probe.py` and `run-smew.py`.

These new validation files remain local. `artifact-review.json` records a scan
against known local credentials, including archive members. The files retain
public attestation evidence and deployment metadata, and contain no worker roots
or participant private-key exports.
