# Architecture Decision Records

Developed by: Yasar Mulani

Each significant design decision in Agent Runtime Security is recorded as an ADR. ADRs explain why the system is built the way it is, which alternatives were rejected, and what each decision costs.

| ID | Title | Status |
| --- | --- | --- |
| [ADR-001](ADR-001-pipeline-stage-order.md) | Fixed Pipeline Stage Order with Egress Check Before Execution | Accepted |
| [ADR-002](ADR-002-default-deny-single-grant-authority.md) | Default Deny and a Single Grant Authority | Accepted |
| [ADR-003](ADR-003-fail-closed-error-semantics.md) | Fail-Closed Error Semantics | Accepted |
| [ADR-004](ADR-004-security-labels-and-coarse-taint.md) | Two-Dimensional Security Labels and Coarse Session Taint First | Accepted |
| [ADR-005](ADR-005-policy-representation.md) | Policy Representation as a Small Declarative YAML Language | Accepted |
| [ADR-006](ADR-006-tamper-evident-audit-log.md) | Tamper-Evident, Hash-Chained Audit Log | Accepted |
| [ADR-007](ADR-007-deterministic-time-and-identifiers.md) | Injectable Time and Identifier Sources for Deterministic Replay | Accepted |
| [ADR-008](ADR-008-simulated-tools-not-a-sandbox.md) | Simulated Tools Only; ARS Is Not a Sandbox | Accepted |
| [ADR-009](ADR-009-canonicalise-before-authorise.md) | Canonicalise Before Authorise, and Enforce Read-Only at the Engine | Accepted |
| [ADR-010](ADR-010-delegated-authority-as-intersection.md) | Delegated Authority as the Intersection of User and Agent Grants | Accepted |

New ADRs start from [TEMPLATE.md](TEMPLATE.md). An ADR that changes an accepted decision supersedes it rather than editing it.
