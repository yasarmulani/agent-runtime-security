# ADR 001: Fixed Pipeline Stage Order with Egress Check Before Execution

Title: ADR 001: Fixed Pipeline Stage Order with Egress Check Before Execution

Document ID: ADR-001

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

ARS mediates every tool call an agent makes. A call passes through several independent checks: who is calling and for whom, whether the arguments are well formed, whether policy permits the operation, whether human approval is needed, whether budgets allow it, whether data may leave the environment, and finally which credentials the tool needs.

Each check can only be correct if the checks before it have already run. Policy must evaluate the resolved file path, not the raw string the agent sent. The egress check must run before the executor sends anything to an external destination. The credential broker must not attach a credential to a call that a later check would reject.

An earlier draft of the architecture placed the outbound information-flow check after the tool executor. In that ordering the data has already left by the time the check runs, so the check can only observe a leak, not prevent it.

## Problem

ARS needs a stage order that:

- Guarantees that every check that can prevent a side effect runs before that side effect.
- Cannot be accidentally rearranged by a configuration change.
- Makes the order visible to a reviewer in one place.

## Decision

ARS defines one canonical stage order, declared once in `ars.core.types`:

```text
Pre-execution:   IDENTITY -> VALIDATION -> POLICY -> APPROVAL -> BUDGET -> EGRESS -> CREDENTIALS
Execution:       EXECUTOR
Post-execution:  RESPONSE_LABEL -> LEDGER_UPDATE
```

The `Gateway` constructor rejects any configuration whose stages are out of canonical order, duplicated, or placed in the wrong phase. The error is raised at construction time, never at request time.

A deployment may omit stages (Phase 0 runs with very few) but may never reorder them.

## Stage Rationale

| Position | Stage | Why it is here |
| --- | --- | --- |
| 1 | IDENTITY | Every later decision depends on who the agent is acting for. |
| 2 | VALIDATION | Normalises arguments (resolves paths, parses SQL, parses URLs) so policy evaluates what will actually execute. |
| 3 | POLICY | The single authority that can grant a call (ADR-002). |
| 4 | APPROVAL | Only meaningful once policy has asked for approval. |
| 5 | BUDGET | Charged only for calls that are otherwise permitted, so denied calls do not exhaust budgets. |
| 6 | EGRESS | Reads the session provenance ledger and blocks labelled data from reaching outbound tools. Runs before execution so a leak is prevented, not merely logged. |
| 7 | CREDENTIALS | Last, so a credential is attached only to a call that has passed every other check. |
| Post 1 | RESPONSE_LABEL | Labels tool output before the agent sees it. |
| Post 2 | LEDGER_UPDATE | Records the new provenance in the session ledger for the next egress check. |

The session ledger is therefore read before execution (by EGRESS) and written after execution (by LEDGER_UPDATE). It is a feedback edge in the architecture diagram, not a stage between the executor and the external tool.

## Rejected Alternatives

### Egress check after execution

Rejected because it can only detect exfiltration after the data has left.

### Configurable stage order

Rejected because a configurable order is a configurable vulnerability. There is no legitimate deployment in which policy should run before validation or credentials before egress.

### Each stage declares its own dependencies

Rejected because a dependency graph is harder to review than a single ordered list, and the dependencies here are total, not partial.

## Consequences

### Benefits

- A reviewer can read the full order in one tuple.
- Misconfiguration fails loudly at start-up.
- The egress guarantee is structural, not a convention.

### Tradeoffs

- Adding a new stage kind requires a code change to the canonical order and a new ADR.
- Stages cannot run in parallel. The latency cost is measured in Phase 3.

## Future Considerations

- A stage that needs to run in two positions (for example, a second egress check for multi-step tool chains) would need a new stage kind rather than a reorder.
- Phase 3 will measure per-stage latency to confirm the sequential design is affordable.
