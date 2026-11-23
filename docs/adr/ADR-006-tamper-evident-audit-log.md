# ADR 006: Tamper-Evident, Hash-Chained Audit Log

Title: ADR 006: Tamper-Evident, Hash-Chained Audit Log

Document ID: ADR-006

Version: 1.1

Status: Accepted

Original Author:
Yasar Mulani

Decision Owner:
Yasar Mulani

Developed By:
Yasar Mulani

Contributors:
None

Reviewers:
None

Created: 2026-11-23

Last Updated: 2026-11-23 (v1.1: payload arguments fingerprinted)

Project:
Agent Runtime Security (ARS)

Copyright:
Copyright (c) 2026-Present Yasar Mulani

License:
Apache-2.0

---

## Status

Accepted

## Context

The audit log is how ARS answers "what did the agent try, what did the gateway decide, and why". It is also the input for policy replay and security evaluation. A log that can be silently edited cannot support any of these.

The log is also a place where secrets could leak. Tool arguments may contain credentials, and tool output may contain the very data the gateway is protecting.

## Problem

ARS needs an audit record that:

- Detects modification, deletion, reordering and insertion of events.
- Never stores raw secrets or raw tool output.
- Is recorded before side effects, so an action that cannot be logged does not happen.

## Decision

### Event structure and chaining

Each event stores `seq`, `ts_ns`, `session_id`, `call_id`, `event_type`, `payload`, `prev_hash` and `hash`. The hash is SHA-256 over the canonical JSON encoding of every field except `hash`. The first event links to a genesis hash of 64 zeros.

`verify_events` checks, for every event: sequence continuity, that `prev_hash` matches the previous event's hash, and that the stored hash matches the recomputed hash. It reports the first sequence number where any check fails.

Opening an `AuditLog` over existing storage verifies the chain first and refuses to append to a broken one.

### What is recorded

For every call: request received, each stage result, the decision, execution started, and either the execution result or the error, followed by post-stage results. The decision is recorded before execution starts (ADR-003).

### What is not recorded

- **Raw tool output.** The log records the SHA-256 of the canonical output, its size in bytes, and its label. The content itself is never logged.
- **Free-text payload arguments.** The `content`, `body` and `subject` arguments are recorded as SHA-256 plus size. An exfiltration attempt carries the secret in exactly these fields, so logging them verbatim would copy the secret into the log even when the call is denied.
- **Sensitive argument values.** A key-based redactor replaces values under keys such as `password`, `token`, `api_key` and `authorization` at every nesting depth with `[REDACTED]`.

Redaction happens before hashing. The chain proves the integrity of what was logged, not of the original unredacted payload.

## Known Limitations

These are tested and documented, not hidden:

- **Whole-log rewrite.** An attacker who can rewrite the entire log can recompute every hash. A hash chain alone cannot detect this.
- **Tail truncation.** Dropping the most recent events leaves a valid shorter chain. `test_truncation_is_not_detectable_without_an_external_anchor` asserts this limitation explicitly.
- **Key-based redaction is incomplete.** A secret under an innocuous key name (for example, `"body"`) is not redacted. This is why raw output is fingerprinted instead of logged.

## Rejected Alternatives

### Plain append-only file

Rejected because it gives no way to detect edits.

### Logging raw tool output for easier debugging

Rejected because the log would become the easiest place to exfiltrate the data the gateway protects.

### Signing every event

Deferred. Per-event signatures add key management for little benefit over a hash chain with signed periodic checkpoints.

## Consequences

### Benefits

- Any in-place edit, deletion, insertion or reordering is detected and located.
- Secrets are kept out of the log by design, with redaction as a second layer.
- Decisions are durable before side effects.

### Tradeoffs

- Fingerprinted output cannot be inspected from the log alone. Replay (Phase 4) needs a separate, access-controlled trace store for recorded outputs.
- `fsync` on every event (the default for the file sink) costs latency. It can be disabled for tests and benchmarks.

## Future Considerations

- Signed checkpoints every N events, anchored outside the gateway host, to detect whole-log rewrite and truncation.
- A separate, encrypted trace store for replay inputs.
