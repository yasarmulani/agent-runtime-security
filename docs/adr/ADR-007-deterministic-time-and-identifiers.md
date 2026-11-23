# ADR 007: Injectable Time and Identifier Sources for Deterministic Replay

Title: ADR 007: Injectable Time and Identifier Sources for Deterministic Replay

Document ID: ADR-007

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

ARS will support two kinds of replay (Phase 4):

- **Execution replay**: re-run a recorded session and get the same decisions.
- **Policy replay**: run a recorded session against a new policy version and report which decisions change.

Both require that decisions depend only on recorded inputs. Wall-clock time and random identifiers are the most common sources of hidden nondeterminism. Budgets depend on time, audit events carry timestamps, and calls carry identifiers.

## Problem

Ensure that no gateway component reads hidden nondeterministic state, so that replay is possible by construction rather than by later refactoring.

## Decision

- No gateway component calls `time.time()`, `datetime.now()`, `uuid.uuid4()` or `random` directly.
- Time is supplied by an injected `Clock` (`now_ns() -> int`). Production uses `SystemClock`. Tests, demos and replay use `ManualClock`, which advances by a fixed step per read.
- Identifiers are supplied by an injected `IdSource`. Production uses `UuidIds`. Tests and replay use `SequentialIds`.
- All hashing uses one canonical JSON encoding (sorted keys, compact separators, NaN and Infinity rejected), so identical inputs always produce identical hashes.

## Rejected Alternatives

### Patch time and randomness in tests

Rejected because monkey-patching works for tests but does not give replay a supported interface, and it fails silently when a new call site is added.

### Record and replay at the system-call level

Rejected as far heavier than needed. The gateway's nondeterminism is limited to time, identifiers and tool output, all of which can be injected or recorded.

## Consequences

### Benefits

- Two runs with the same clock, identifiers and inputs produce byte-identical audit logs.
- Policy replay can be added without changing component interfaces.

### Tradeoffs

- Every component that needs time takes a constructor argument.
- Replay fidelity still depends on recording tool outputs, which Phase 4 adds.

## Future Considerations

- A lint rule or test that fails if `time`, `uuid` or `random` is imported outside `ars.core.clock`.
