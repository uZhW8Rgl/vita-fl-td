# External security probes through SMEW/SMA

`security` trains the configured deployment first (the evaluated profile uses six
workers and five successful training rounds). The TD then runs three bounded
probes against the actual public Phala services. These are external HTTP checks
and read-only EVM simulations, not local SUT unit tests. The normal deployed-agent
inference workflow is the positive control. Tool-order manipulation and evidence
mutation are not performed.

## Invocation and payload

Configure a separate `security.command`:

```yaml
security:
  command:
    - python
    - -m
    - vita_fl_td.security_bridge
    - --agent-url
    - https://YOUR-UI-ORIGIN
    - --scitt-url
    - https://YOUR-SCITT-ORIGIN
  timeout_seconds: 600
```

The Runner supplies one JSON object on stdin:

```json
{
  "output_directory": "/path/to/scenario-artifacts",
  "timeout_seconds": 600,
  "control_url": "https://DIRECT-CONTROL-ORIGIN",
  "rpc_url": "https://RPC-ORIGIN",
  "admin_token_env": "CONTROL_ADMIN_TOKEN",
  "expected_image_digest": "ghcr.io/ORG/worker@sha256:ACTUAL_64_HEX_DIGEST",
  "expected_system": {
    "chain_id": 31337,
    "gm_storage": "0xACTUAL_GM_ADDRESS",
    "device_registry": "0xACTUAL_REGISTRY_ADDRESS",
    "aggregator_selection": "0xACTUAL_SELECTION_ADDRESS"
  },
  "expected_model": {
    "model_round": 6,
    "model": "ACTUAL_FINALIZED_MODEL_CID"
  }
}
```

Examples contain placeholders and are not runnable deployment configuration.
Use a host-specific `NETRC` entry for the UI and the named environment variable
for the existing Control administrator token. Neither secret goes into stdin or
artifacts. `control_url` must be the **direct** Control origin: the authenticated
UI proxy itself injects an administrator token, so testing a wrong Bearer token
through that proxy would not test Control authorization.

`--scitt-development` is rejected. The separate SCITT reader validates the
server chain, validity and hostname using `SCITT_CA_CERT`, a configured HTTPS
certificate-distribution origin, or the managed Phala runtime's authenticated
`-8002` certificate endpoint before using direct `-8000s` TLS. Publicly trusted
log certificates use the ordinary root store. UI, Control and RPC also verify
TLS; remote plaintext HTTP is refused. The receiver probe retains its explicit
attested-key pin instead of substituting ordinary Web-PKI authentication.

## Executed probes and oracles

| Probe | Requests and exact oracle | Threat association and boundary |
|---|---|---|
| `auth-boundaries` | UI session listing without credentials and with wrong Basic credentials: HTTP 401 with the configured Basic challenge. A protected direct Control inventory read first verifies the real admin credential. The current configuration is read with that credential. Two POSTs send those same configuration values with absent or wrong credentials: HTTP 401 and `invalid control administrator token`. Authorized readback must be unchanged. | T1/T9 access-control facets. Does not prove attestation admission or general prompt-injection resistance. No reset, training start, scaling or destructive operation is probed. |
| `coordination-guards` | Resolve and verify the configured contracts and chain, then pin all reads/simulations to one block. `reportAggregatorTimeout` with a stale round must revert with `timeout round mismatch`; with a wrong aggregator, `timeout aggregator mismatch`. An unregistered action key calling `setSystemState` must revert with `action key not registered`. A foreign caller changing registry image policy must revert with `not owner`. Require canonical ABI `Error(string)` bytes. | T1/T2/T6 authorization/context facets. Uses `eth_call` only: no signed transaction, accepted attack transaction, receipt, gas expenditure or persistent state transition is claimed. No early-window, duplicate-vote or quorum threshold experiment is inferred from these four guards. |
| `inference-auth` | After successful normal inference, request model fetch, the actual successful job, and execution of that job with absent authorization, then with a deliberately invalid token/PoP and spoofed session/TLS headers. Every response must be HTTP 401 with `Invalid attested agent authorization`. | T5/T9 service-access facets. These checks do not establish all encryption, key-custody or semantic properties. |

The positive control uses the existing three deterministic tools on the deployed
agent, requires their Sello and attestation-session records, and fetches the exact
published SCITT statement. The ordinary cloud bridge checks the finalized model,
image and contract pins, actual job identity, published evidence hashes, and the
agent's DCAP-verified result. It remains the full verifier; the TD's readback is a
hash-binding check, not a second local DCAP verification.

W0 exposes RA-TLS with a self-signed certificate. Before **each** negative
inference HTTP request, a separate transport establishes TLS, extracts the actual
peer's SubjectPublicKeyInfo and compares its SHA-256 to the final positive
control's agent-verified attestation-session key. The origin must also match the
frozen registry's `getSelloReceiver(roster[0])`. Only then are HTTP bytes sent.
A missing anchor, wrong certificate, changed key or different receiver is ERROR,
never an authentication PASS. This transport does not use public CA authentication;
its authority is the exact key verified by the deployed agent. It cannot carry
real tokens or cookies. The forged headers contain no secrets.

## Results and retained evidence

Stdout returns one JSON object with `ok`, `status` (`PASS`, `FAIL`, `ERROR`),
`stage: security-probes-completed`, `execution_mode: cloud-agent-security`,
`checks`, `coverage_gaps`, `inference`, `agent_session_id` and timing fields.
Each executed check has `name`, `threats`, `boundary`, `expected`, `actual`,
`passed`, `status` and `duration_seconds`. `REQUIRED_CHECKS` fixes the complete
16-check sequence; an empty or incomplete list cannot pass the Runner.

`security.json` stores the report and `security-steps.jsonl` stores observations
as they complete. `cloud-agent.json` and `cloud-agent-steps.jsonl` retain the
positive control's safe metadata, session ID and record/transaction references.
The surrounding TD/SMEW result supplies scenario configuration and deployment
provenance. Bodies from arbitrary error responses and authentication secrets are
not archived; rejected-response hashes and exact-reason match booleans are saved.
Responses are size-limited. A shared deadline and the CLI/Runner process timer
bound the complete execution. Socket errors, TLS failures, redirects, HTTP 5xx,
wrong JSON-RPC errors and unavailable positive controls cannot establish rejection.

A FAIL means an executed oracle did not hold. ERROR means the required evidence
could not be obtained or interpreted. An ERROR may leave only a partial check
list; already collected observations remain in the artifacts. Offline tests use
mock transports and certificates solely to test this driver and are not Phala
security results.

## Coverage limits for Chapter 4

| Threat | This scenario's scope |
|---|---|
| T1 | Selected authorization guards; genuine substituted-workload admission is not attempted. |
| T2 | Stale round/aggregator guards; valid PoP/quote replay and superseded-key matrices are not attempted. |
| T3 | SKIP: no existing external interface injects signed-shard mutations. |
| T4 | Positive finalized-publication binding; no active storage substitution. |
| T5 | Unauthorized service requests; no general plaintext-disclosure or key-extraction claim. |
| T6 | Context/authority simulations only. Actual stopped-CVM recovery, distinct reporters, quorum, preserved publication and successful-round accounting belong to the separate `recovery` scenario. |
| T7 | SKIP/residual: valid poisoned updates and clinical correctness are not prevented by these checks. |
| T8 | Positive inference/evidence binding only; manipulated evidence is not submitted. |
| T9 | UI/Control/receiver authorization only. Tool order and general prompt injection are not tested. |
| T10 | Positive receipt/evidence completeness; no induced suppression or log outage. |
| T11 | Exact published-byte readback; independent split-view detection remains residual. |
| T12 | Bounded driver execution, no infrastructure-wide DoS experiment. |
| T13 | SKIP/assumption boundary: root, key, primitive or governance compromise. |
| T14 | SKIP/residual: systemic collusion or economic manipulation. |

Every listed gap is serialized with `status: SKIP` and no `passed` field. A PASS
for the selected probes is not a claim that an entire T1–T14 threat is prevented.
