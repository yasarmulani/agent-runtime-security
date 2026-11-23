# ADR 003: Fail-Closed Error Semantics

Title: ADR 003: Fail-Closed Error Semantics

Document ID: ADR-003

Version: 1.0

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

Last Updated: 2026-11-23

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

Security controls fail in practice through ordinary bugs: a policy file that does not parse, a ledger lookup that raises `KeyError`, a stage that returns `None` instead of a result. An attacker who can reliably trigger an error in a control should not thereby disable it.

Failures also occur after a call has been authorised: the tool itself can fail, and a post-execution stage (labelling, ledger update) can fail after the tool has already produced output.

## Problem

ARS must define, for every failure point, whether the call proceeds, and what the agent receives.

## Decision

| Failure point | Behaviour | Result |
| --- | --- | --- |
| Pre-execution stage raises | Converted to DENY, reason `stage_error`, exception type and message (truncated) in detail | Not executed |
| Stage returns wrong type or wrong stage kind | Converted to DENY, reason `stage_contract_violation` | Not executed |
| Stage emits a signal it does not own | Converted to DENY, reason `signal_not_permitted` | Not executed |
| Audit write of the decision fails | `AuditWriteError` propagates to the caller | Not executed |
| Executor raises | Recorded as `execution_error` | `EXECUTION_FAILED`, no output |
| Post-execution stage raises | Recorded as `post_stage_error` | `OUTPUT_WITHHELD`, no output |

Two of these need explanation.

**Audit failure stops execution.** The decision is recorded before the executor runs. If that record cannot be written, the gateway raises instead of executing. An action that cannot be audited does not happen.

**Post-stage failure withholds output.** By the time a post-execution stage runs, the tool has executed and any side effect has happened. Fail-closed cannot undo that. What it can do is refuse to hand the agent output that was never labelled, because unlabelled output in the agent's context would escape the information-flow controls. The status `OUTPUT_WITHHELD` makes clear that side effects may have occurred.

## Rejected Alternatives

### Fail open on internal errors to preserve availability

Rejected because it turns any crash in a control into a bypass of that control.

### Retry failing stages

Rejected for Phase 0 because retries hide bugs and complicate deterministic replay. Transient-failure handling, if needed, belongs inside a stage, not in the pipeline.

### Return output unlabelled when labelling fails

Rejected because it defeats information-flow control exactly when the labeller is broken.

## Consequences

### Benefits

- Errors reduce availability, never security.
- Every failure has a distinct, machine-readable reason code that appears in the audit log.

### Tradeoffs

- A buggy stage blocks legitimate work. This is intended and visible.
- Exception messages appear in decision details and the audit log. Stages must not put secrets in exception messages. The audit redactor provides partial protection only (ADR-006).

## Future Considerations

- Phase 3 will report the false-block rate, which includes blocks caused by stage errors.
- A circuit breaker that alerts on repeated stage errors may be added for operations.
