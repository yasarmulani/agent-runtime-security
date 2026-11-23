# ADR 008: Simulated Tools Only; ARS Is Not a Sandbox

Title: ADR 008: Simulated Tools Only; ARS Is Not a Sandbox

Document ID: ADR-008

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

ARS needs tools to mediate: a filesystem, HTTP, email and a database. The quickest route is to wrap the real ones on the host machine. Doing so would make ARS's guarantees depend on correct operating-system isolation, which is a separate and much harder security engineering problem. Running untrusted operations on a host while calling the result "sandboxed" would be a false claim.

## Problem

Decide what the tools in v0.1 actually do, and state clearly what security boundary ARS does and does not provide.

## Decision

All v0.1 tools are simulated in-process:

| Tool | Simulation |
| --- | --- |
| File read and write | In-memory virtual filesystem, including directories and symlinks, so traversal and symlink-escape attacks are realistic. No host filesystem access. |
| HTTP | A registry of fake domains returning scripted responses, including pages containing prompt-injection payloads. No network access. |
| Email | An in-memory outbox. |
| SQL | In-memory SQLite opened through a read-only connection for read-only principals, plus statement parsing. |

ARS is a **policy enforcement and information-flow control layer**. It decides whether a tool call may happen and what the agent may see afterwards. It is **not** a process, container or virtual-machine sandbox, and it makes no claim about containing arbitrary code.

## Rejected Alternatives

### Wrap real host tools from the start

Rejected because it couples the project's correctness to OS isolation it does not implement, and makes the attack suite unsafe to run.

### Run tools in containers

Deferred. Containers are a reasonable later execution back end, but they are not a security boundary by default, and hardening them is out of scope for v0.1.

## Consequences

### Benefits

- The full attack suite runs safely on any machine, including in CI.
- Attack scenarios are deterministic and reproducible.
- The README and threat model can state the boundary precisely.

### Tradeoffs

- Simulated tools may not match every edge case of real tools (for example, filesystem race conditions). Simulations model the cases the attack scenarios need, and the gaps are listed in `docs/limitations.md`.

## Future Considerations

- Real-tool executors behind the same `Executor` interface, paired with a separately engineered isolation layer and its own threat model.
- MCP server adapters (v0.3) that mediate real MCP tools. The isolation of those servers remains their operator's responsibility.
