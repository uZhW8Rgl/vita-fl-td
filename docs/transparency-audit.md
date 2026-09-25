# Independent verification of published inference evidence

The cloud workflow can require a second verification in `vita-fl-td`. The driver
retrieves the actual SCITT statements for the current three-tool inference run;
it does not use the agent's `ok` flags as cryptographic evidence. Enable
`inference.transparency_audit: true` and add `--audit-policy <public-policy.json>
--vita-repo <VITA checkout>` to both cloud-agent and security bridge commands.
The selected checkout and verifier source hashes are recorded in the audit.
The driver environment needs the dependencies in VITA's `agent/requirements.txt`.

A successful run contains 17 audit checks:

| Checks | Evidence and independent operation |
|---|---|
| 10 SCITT | Fetch each statement; verify its publisher signature and CCF inclusion proof against the preselected log keys. Check the included transaction and exact byte hashes. |
| 1 AIR/TDX | Verify AIR signature, request/response/model hashes, quote binding, RTMR3 replay, image and deployment policy. Ask the official Phala verifier to appraise both session and inference quotes again. |
| 3 attestation sessions | Recheck each tool's published session evidence, admitted receiver key, deployment measurements and quote. |
| 3 Sello | Verify receiver signature, decrypt the owner receipt and supplementary context, verify the original JWT with the issuer public key, and recompute exact request/response hashes and session bindings. |

The final Sello request must name this run's inference job, and its exact output
must equal the separately published AIR bundle. The receiver origin and Sello
key come from the committed DeviceRegistry roster at a recorded chain block.
Model round/CID, image digest, contracts, chain and platform allowlist are local
scenario policy. Neither published evidence nor a receipt selects its own trust
anchor.

## Public evidence and owner access

AIR bundles already include the raw quotes, session evidence, exact inference
request/response, model manifest, event log and application compose.

For new RA-TLS TEE calls, VITA additionally publishes
`sello-verification-context`. This HPKE-encrypted record contains the original
JWT and exact tool input/output. Its domain-separated authenticated data bind
it to the signed Sello receipt digest. The tool receipt's `owner_audit` metadata
locates it. The ordinary receipt remains unchanged. Failed supplementary
publication prevents the agent from returning a successfully verified tool result.

The auditor receives only `SELLO_OWNER_HPKE_PRIVATE_KEY` for decryption, alongside
the public token issuer key. It does not need the token issuer signing seed or
an agent PoP private key. Decrypted context remains in memory; archives contain
only the already published encrypted statements and public verification facts.
Older receipts without this supplementary context cannot receive a complete
owner-audit PASS.

## Trust bootstrap and result artifacts

Before the run, fetch `GET /api/transparency/trust-anchors` through the deployed
UI's authenticated HTTPS origin. Persist `scitt_keys_cbor_base64` and its SHA256
in the local public policy. The endpoint reads only the configured SCITT service
and rejects private or unexpected COSE key fields. This authenticates the
operator-selected deployment keys through the UI; it is not TEE attestation of
the bootstrap service. Keep the internal `SCITT_URL` distinct from the external
SCITT fetch URL and the owner's configured `SELLO_LOG_URLS`.

The public policy has schema version 1 and contains:
`scitt_url`, optional `scitt_service_url`, `scitt_keys_cbor_base64`,
`scitt_keys_sha256`, `trust_bootstrap: authenticated-deployment-ui`,
`expected_runtime_rpc_url`, `allowed_platform_measurements`,
`token_issuer_public_key` (32-byte hex), `owner_subject`,
`owner_key_env: SELLO_OWNER_HPKE_PRIVATE_KEY`, and optional
`quote_timeout_seconds`. The owner key is supplied separately in that environment
variable as 32-byte hex. Never place private keys in policy JSON or campaign YAML.

Each run exports `transparency-audit.json` and `transparency-evidence.zip` inside
`run-artifacts.zip`. The latter contains exact downloaded statements, the public
policy and audit report. Partial failures remain visible. A required missing,
incomplete or rejected audit prevents scenario PASS. SMEW/Marimo displays the
individual outcomes and recorded verification boundaries.

The current live audit evaluates AIR freshness against the driver's own clock.
Reappraisal of old archives needs an independently validated historical time
anchor; copying a receipt's claimed timestamp into the verification clock is
not a freshness check.

## Scope

This is independent execution using the recorded production cryptographic
primitives, not a separately developed cryptographic implementation. Intel
quote/collateral appraisal is requested afresh from the official Phala API.
The auditor did not observe the original TLS handshake, challenge generation or
request PoP. SCITT inclusion does not establish log completeness or absence of
split views. The SCITT publisher's embedded certificate proves its signature
but is not a separately pinned publisher identity; AIR and Sello identities are
checked through their own attestation and registry bindings.

AIR uses EAT `eat_profile` and nonce claims inside COSE/CWT. Platform evidence is
a native TDX quote plus the measured event log; VITA currently does not issue a
separate platform EAT or a verifier-signed AR4SI token.
