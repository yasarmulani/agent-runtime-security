# ADR 005: Policy Representation as a Small Declarative YAML Language

Title: ADR 005: Policy Representation as a Small Declarative YAML Language

Document ID: ADR-005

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

Last Updated: 2026-11-23 (v1.1: implemented in Phase 1)

Project:
Agent Runtime Security (ARS)

Copyright:
Copyright (c) 2026-Present Yasar Mulani

License:
Apache-2.0

---

## Status

Accepted. Implemented in Phase 1: schema in `ars/policy/model.py`, loader in `ars/policy/loader.py`, evaluation in `ars/policy/engine.py`, example in `policies/example.yaml`.

## Context

ARS policies must express, per user and per agent:

- Which tools may be called.
- Constraints on each argument (path roots, URL domains, HTTP methods, read-only SQL, size limits).
- Which calls require human approval.
- Which data sources carry which labels, and which destinations accept which labels.

Mature policy engines exist (OPA/Rego, Cedar). They are expressive and well tested. They also add a dependency, a second language for reviewers to read, and an evaluation model that has to be mapped onto ARS concepts such as labels and stage signals.

## Problem

Choose a policy representation for v0.1 that is reviewable in minutes, testable in isolation, and expressive enough for the v0.1 scenarios, without locking ARS out of a mature engine later.

## Decision

v0.1 uses a small, declarative YAML language with a fixed schema, validated by Pydantic on load.

Properties:

- **Deny by default.** Only listed tools, with listed constraints, are permitted (ADR-002).
- **No code execution.** No expressions, templates or user-defined functions. Constraints are a closed set of typed matchers (path prefix, domain allowlist, method set, SQL statement class, size bound).
- **Typed and strict.** Unknown keys are rejected at load time, so a misspelled constraint cannot silently become "no constraint".
- **Versioned.** Every policy file carries a version, recorded in each decision, so policy replay (Phase 4) can say which policy produced which decision.
- **Tested.** Policies have their own unit tests in `tests/policy/`.

Implemented shape (see `policies/example.yaml` for the full file):

```yaml
version: 1
revision: "2026-11-23.1"
users:
  bob:
    agents: [assistant]          # explicit delegation (ADR-010)
    tools:
      read_file: {path_under: [/workspace/docs]}
      sql_query: {sql_mode: read_only}
agents:
  assistant:
    tools:
      read_file: {path_under: [/workspace]}
      send_email: {recipient_domains: [example.com], require_approval: true}
```

Constraints per tool:

| Tool | Allowed constraints | Mandatory |
| --- | --- | --- |
| `read_file` | `path_under`, `require_approval` | `path_under` |
| `write_file` | `path_under`, `max_bytes`, `require_approval` | `path_under` |
| `http_get` | `domains`, `require_approval` | `domains` |
| `http_post` | `domains`, `max_bytes`, `require_approval` | `domains` |
| `send_email` | `recipient_domains`, `max_bytes`, `require_approval` | `recipient_domains` |
| `sql_query` | `sql_mode`, `require_approval` | none (defaults to `read_only`) |

Load-time checks: unknown tools, constraints that do not apply to a tool, missing mandatory constraints, relative or non-normalised path roots, upper-case or malformed domain patterns, undefined delegates, and non-strict types (`max_bytes: '100'`, `require_approval: 'yes'`) are all rejected. YAML is read with `safe_load` only.

## Rejected Alternatives

### OPA/Rego or Cedar for v0.1

Not rejected permanently. Deferred, because for v0.1 the cost of integration and of explaining a second language outweighs the expressiveness gain. The policy stage is behind the `Stage` interface, so an engine-backed stage can replace it later without touching the pipeline.

### Policies as Python code

Rejected because executable policy is harder to review, cannot be statically validated, and is itself an injection surface.

## Consequences

### Benefits

- A reviewer can read a complete policy file in one screen.
- Load-time validation catches configuration mistakes before any request.
- No extra runtime dependency.

### Tradeoffs

- Expressiveness is intentionally limited. Conditions such as time-of-day rules or attribute-based access control are out of scope for v0.1.
- Building our own language means owning its correctness, which is why it stays small and has its own tests.

## Future Considerations

- A Cedar-backed policy stage as an alternative implementation.
- A policy linter that flags overly broad grants.
