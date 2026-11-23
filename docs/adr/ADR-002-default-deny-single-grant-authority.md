# ADR 002: Default Deny and a Single Grant Authority

Title: ADR 002: Default Deny and a Single Grant Authority

Document ID: ADR-002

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

The gateway composes several stages. If any stage can authorise a call, then a bug in a stage unrelated to authorisation (a budget counter, a validator) could accidentally grant access. If no stage is required to authorise a call, then an empty or partially configured pipeline would allow everything.

Human approval adds a second positive decision. It must only ever confirm a grant that policy has already made conditionally; it must never create a grant on its own.

## Problem

ARS needs grant semantics in which:

- The absence of an explicit grant is a denial.
- Exactly one component can create a grant.
- Approval can only satisfy a requirement that policy raised.
- Any stage can still refuse a call after it has been granted.

## Decision

Pre-execution stages return one of five signals:

```text
CONTINUE          no objection, grants nothing
GRANT             authorise the call                 (POLICY only)
REQUIRE_APPROVAL  conditional grant pending approval (from POLICY)
                  or halt pending approval           (from any other stage)
APPROVED          outstanding approval is satisfied  (APPROVAL only)
DENY              refuse; final                      (any stage)
```

The pipeline enforces:

- A call is allowed only if POLICY emitted GRANT, or emitted REQUIRE_APPROVAL followed by APPROVED, and no stage emitted DENY.
- If no stage grants, the verdict is `DENY` with reason `default_deny`.
- GRANT from any stage other than POLICY, or APPROVED from any stage other than APPROVAL, is converted to `DENY` with reason `signal_not_permitted`.
- APPROVED when no approval is outstanding is converted to `DENY` with reason `stage_contract_violation`.
- If policy requires approval and no APPROVAL stage satisfies it, the verdict is `PENDING_APPROVAL` and the tool is not executed.
- A DENY from any stage after a grant (for example, EGRESS) is final.

## Delegated Authority

Every call carries a `Principal` with both a `user_id` and an `agent_id`. The agent acts on behalf of the user. When the policy engine lands in Phase 1, the effective permission set is the intersection of what the user may do and what the agent is allowed to do. This prevents a confused-deputy attack, where a low-privilege user steers a high-privilege agent into acting beyond the user's own authority.

## Rejected Alternatives

### Allow by default, deny by rule

Rejected because a missing rule becomes an open door, and an empty pipeline allows everything.

### Any stage may grant

Rejected because it widens the trusted computing base to every stage.

### Approval as an independent grant

Rejected because it would let a human approve an action that policy never considered permissible, and it makes approval fatigue a direct path to privilege escalation.

## Consequences

### Benefits

- The trusted grant logic is one stage and one approval step.
- A misconfigured or empty deployment is safe.
- Later controls (budget, egress) cannot be bypassed by a policy grant.

### Tradeoffs

- Every legitimate operation needs an explicit policy rule. False blocks are expected early on and will be measured in Phase 3.

## Future Considerations

- Phase 4 binds approvals to a canonical hash of the exact arguments and adds expiry, so an approval cannot be replayed for a modified call.
- Non-policy stages that want approval (for example, an egress check on borderline data) currently halt with `PENDING_APPROVAL`. A richer approval flow for those stages may be proposed in a separate ADR.
