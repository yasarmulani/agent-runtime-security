# ADR 010: Delegated Authority as the Intersection of User and Agent Grants

Title: ADR 010: Delegated Authority as the Intersection of User and Agent Grants

Document ID: ADR-010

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

One agent often serves many users. The agent is configured with the capabilities it needs for the most demanding user, so it usually has more access than any single user. If the gateway checks only the agent's permissions, a low-privilege user can direct the agent to act beyond that user's own authority. This is the classic confused-deputy problem.

The reverse also matters. A powerful user should not get unlimited power through a narrowly scoped agent; an agent built only to summarise documentation should not write to the database because its user can.

## Problem

Define the effective permission of a call made by agent A on behalf of user U.

## Decision

### Delegation must be explicit

A user lists the agents permitted to act on their behalf (`users.<name>.agents`). The IDENTITY stage denies a call if the user or agent is unknown (`unknown_principal`) or if the user has not delegated to that agent (`delegation_not_permitted`).

### Effective permission is the intersection

The POLICY stage permits a call only if:

1. the tool is granted to the user **and** to the agent, and
2. the normalised call satisfies **every** constraint of the user's rule **and** of the agent's rule.

Derived values follow the same rule:

| Aspect | Effective value |
| --- | --- |
| `path_under`, `domains`, `recipient_domains` | The call must fall inside both lists |
| `max_bytes` | The payload must fit both limits (the smaller one applies) |
| `sql_mode` | `read_write` only if both rules say `read_write`; otherwise `read_only` |
| `require_approval` | Required if either rule requires it |

The denial detail names which side refused (for example, `user 'bob': path ... outside allowed roots`), so an operator can see whether a block came from the user's grant or the agent's cap.

### Grants are always scoped

Every file grant must have `path_under`, every HTTP grant `domains`, and every email grant `recipient_domains`. A policy that omits a mandatory constraint fails to load. An "allow everything" rule cannot be written by accident.

## Rejected Alternatives

### Agent permissions only

Rejected because it enables the confused deputy.

### User permissions only

Rejected because it lets a narrowly scoped agent exercise the full authority of a powerful user, and it removes the agent's role as a capability boundary.

### Computing an explicit merged rule

Rejected for v0.1 because evaluating both rules separately is simpler to get right and gives better denial messages. The result is the same.

## Consequences

### Benefits

- A low-privilege user cannot use an agent to exceed their own authority (`tests/adversarial/test_phase1_attacks.py::test_intern_cannot_use_agent_to_read_secrets`).
- A narrow agent stays narrow for every user (`tests/policy/test_policy_engine.py::test_agent_cap_applies_even_when_user_allows_more`).
- Unscoped grants are impossible to load.

### Tradeoffs

- Every tool has to be granted twice, once to the user and once to the agent. Policies are longer.
- Roles and groups are not supported yet, which makes policies for many users repetitive.

## Future Considerations

- Roles or groups as a way to share user grants.
- Per-session narrowing: a task-specific grant that is a subset of the user × agent intersection and expires with the session.
