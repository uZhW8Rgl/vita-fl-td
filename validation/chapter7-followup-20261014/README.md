# Follow-up evaluation, 14 October 2026

Run `prepare_environment.py` with the retained Python 3.12 interpreter, then use
`/tmp/vita-fl-chapter7-followup-env/bin/python run_followup.py components training-mutations inference-mutations --attempt NEW-SAFE-ID`.
For the additional genuine-session substitutions use
`run_followup.py inference-mutations --attempt cross-session-NEW-SAFE-ID`.
Each attempt requires a new output directory; existing reports are never reused.
The orchestrator invokes SMEW, SMA and the test driver as separate processes.

These are local production-component tests and reassessments of retained original
Phala evidence. The component suite uses synthetic platform boundaries. Its added
Foundry case checks a score of 2 becoming 1, idempotent repetition of the same
penalty and no second decrement event. The cross-session condition verifies two
other original sessions independently and rejects their substitution at the
specified session-hash binding. It is neither a live HTTP/TLS attack nor a
substitution across different models. It uses genuine online quote appraisal.

No CVM is started or modified. Provider preflight is read-only. Archived inference
needs the owner's capability from the private environment and the genuine online
appraisal service. It does not require the old CVMs to run. No private owner key
or decrypted owner context is exported. The loopback HTTP service only satisfies
SMA's connectivity check; zero measurement series are configured, and it provides
no synthetic resource or energy samples.

Retained preparation errors include the initial missing-pytest interpreter,
sandbox-denied sockets and SMA child-interpreter import failures. A failed local
assertion while designing the regression fixture was corrected: that fixture
already contained three distinct authenticated synthetic-platform sessions.
These attempts are setup/test-development records, not live security rejections.
Source hashes and exact conditions are preserved per campaign. Assertion counts,
local regressions and re-audits of the same evidence are not independent new
training experiments.
