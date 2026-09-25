# Independent AIR/TDX publication audit

`vita_fl_td.transparency_air_audit` consumes the **actual evidence payload bytes**
retrieved from a SCITT transparent statement. It does not accept the agent's
`dcap_collateral_verified` or other success flags as proof. The caller must first
verify SCITT inclusion against a separately pinned service trust store and bind
the statement to the expected transaction and payload.

## Available published evidence

The AIR-v2 map already contains the numeric request and response, AIR COSE receipt,
AIR public key, per-inference TDX quote and REPORTDATA, model manifest, RTMR3 event
log and Compose document. Fields 11 and 12 additionally contain the complete
canonical RA-TLS session evidence and its SHA-256. That session evidence includes
its own TDX quote, event log, Compose and public claims: challenge, TLS SPKI hash,
AIR and Sello public keys, origin, issuance time and expiry. The agent also logs
these session bytes in separate `attestation-session` entries.

No private key or new verifier endpoint is needed to audit these objects.
The auditor cannot recover an observation of the original TLS handshake from
these published claims. It therefore never manufactures a `VerifiedSession` or
reports that it observed that connection. `SessionBinding` is used solely for
the protocol's mathematical AIR-v2 REPORTDATA calculation.

## Python API and local policy

```python
from vita_fl_td.transparency_air_audit import audit_evidence, audit_session

result = audit_evidence(actual_scitt_payload_bytes, policy, vita_repo=vita_checkout)
session_result = audit_session(actual_session_payload_bytes, policy, vita_repo=vita_checkout)
```

Both raise the safe `AirAuditError` with `stage` and `code` when a required check
fails. Required locally selected policy values are:

- `expected_image_digest`: immutable SHA-256 image reference.
- `expected_system`: `chain_id`, `gm_storage`, `device_registry`.
- `expected_runtime_rpc_url`: expected RPC origin measured in the worker Compose.
- `allowed_platform_measurements`: one or more explicit `{mrtd, rtmr0, rtmr1, rtmr2}`
  tuples, each a 48-byte hexadecimal value. Never derive this allowlist from the
  evidence being verified.
- `receiver_origin` and `receiver_sello_public_key`: independently resolve and pin
  the admitted receiver using the expected registry/chain. The key is 32-byte hex.
- `expected_model`: `model_round` and `model` CID, required for AIR audit and
  selected from the authoritative finalized publication.

Optional `expected_bundle_sha256` and `expected_request_sha256` are checked against
the actual bytes. `quote_timeout_seconds` bounds each fresh Phala appraisal to at
most 30 seconds; the surrounding bridge/Runner must retain its total process
budget. The official Phala verifier destination is fixed by local code, not
selected by published metadata. HTTPS authentication, response/body comparisons
and byte-identical raw-quote retrieval use the existing production helper.

The module imports the established VITA parser/cryptographic functions from the
explicit `vita_repo` checkout and executes them again in the TD. It records the
selected files' SHA-256 values and Git commit, and whether those files differ
from the commit. This is **independent verification execution**, not a separately
implemented Ed25519, CBOR, DCAP or RTMR algorithm.

## Checks and precise scope

The TD checks canonical closed-schema CBOR; image, chain, registry and RPC policy;
finalized model CID/round; manifest and artifact-hash consistency; exact request,
response, nonce and model bindings; the AIR Ed25519 signature; signed quote hash
and measurement fields; both session and per-inference REPORTDATA; replayed RTMR3;
and measured Compose. Each TDX quote receives a fresh cryptographic/collateral
appraisal through the official Phala API, including matching the provider's
retrieved raw quote to the exact submitted bytes. Published agent appraisal
objects are not reused.

The result distinguishes `session.quote_verification` from `inference_quote`.
It explicitly sets `original_tls_connection_verified: false`, records the public
session binding, and lists limitations. It does not establish medical correctness,
resistance to valid poisoned updates, or an independent mathematical computation
proof. It does not fetch and decrypt the native model: it checks the published
manifest's hash identities and authoritative CID/round, with execution attribution
resting on the measured workload and the verified keys.

By default, AIR issuance is checked against the TD's own current clock (300 seconds
maximum age plus 30 seconds skew). `verification_time` is only for an explicitly
trusted time anchor, such as an independently verified SCITT receipt timestamp;
it must never be filled from an unverified AIR/session/agent timestamp. The service
allows an already admitted inference to finish after session expiry, so an expired
session can still have valid historical cryptographic bindings. The audit reports
that expiry without claiming a fresh connection or reconstructing the original
admission event.

## SCITT extraction and trust bootstrap notes

The installed `pyscitt` API uses `GET /entries/{tx}/statement` for a transparent
statement. `GET /entries/{tx}` returns a receipt; the legacy method name
`get_claim` does not make that endpoint an original-statement download.

For the current VITA publishing code, the original statement is a tagged COSE
Sign1 with an empty unprotected header. Its exact original bytes can be recovered
from the transparent statement by preserving the protected-header **bytes**, payload
bytes and signature bytes, removing only the SCITT receipts header 394, requiring
no other unprotected headers, and serializing the original tagged four-element
COSE array with the publisher's encoding. The reconstructed SHA-256 must match the
recorded signed-statement hash. Then
`pyscitt.verify.verify_transparent_statement(transparent, pinned_store, original)`
must verify a nonempty receipt list and the expected registration transaction.
The receipt's commitment to `SHA256(original)` detects a wrong reconstruction;
this procedure is deliberately scoped to VITA's current encoder, not arbitrary
COSE serialization.

`verify_transparent_statement` verifies log receipts and their exact input hash;
it is not a replacement for checking the publisher's COSE signature. The latter
must be checked separately with the publisher key. An embedded X.509 chain can
supply a verification key, but its mere presence does not establish that the
publisher is the intended agent. The publisher root needs its own trust decision.

The direct SCITT endpoints include `/.well-known/scitt-keys` (CBOR COSE key
set), `/jwks`, and `/node/network` (service certificate). The deployment now
exports the configured public key set through
`GET /api/transparency/trust-anchors`, protected by the existing UI proxy's
HTTPS and authentication. This endpoint accepts no URL or verification policy
from its caller. It returns `schema_version: 1`, `service_url`,
`scitt_keys_cbor_base64`, `scitt_keys_sha256`, and
`trust_bootstrap: "authenticated-deployment-ui"`. The TD must acquire and pin
these bytes before the run, then verify all receipts using that fixed key set.

This bootstrap authenticates the deployment's selected log keys. It is not
independent Phala attestation of the export or its internal network connection.
The internal SCITT read client honors the deployment's explicit development TLS
configuration; UI TLS verification remains enabled. Directly fetching keys with
certificate verification disabled instead would be trust on first use, even if
those keys were saved before the run. Report that different boundary honestly.
Never fetch a trust key from an issuer URL named in an untrusted receipt. An
operator-provisioned service certificate/key set remains an alternative bootstrap.
Rotations require an explicit trust decision; do not silently refresh keys from
each evidence item. The log-key export does not establish publisher identity;
AIR/session/Sello payload identity needs its own independent checks.
