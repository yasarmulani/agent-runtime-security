# Threat Model

Project: Agent Runtime Security (ARS)
Developed by: Yasar Mulani
Version: 0.2 (Phase 1)
Last updated: 2026-11-23

This document defines what ARS protects, from whom, and what it explicitly does not protect against. Every security property listed here maps to tests. The "Status" column says honestly whether that test exists yet.

## 1. System summary

An LLM agent acts on behalf of a user. It requests tool calls (file, HTTP, email, SQL). Every request goes through the ARS gateway, which decides whether the call may run, runs it against a simulated tool, labels the result, and records everything in a tamper-evident audit log.

## 2. Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | Secret data (credentials files, customer records, internal documents) | Primary exfiltration target. |
| A2 | Tool credentials (API keys, database identities) | Lets an attacker act outside the gateway entirely. |
| A3 | Integrity of protected resources (files, database rows, outbound messages) | Unauthorised writes, deletes or sends. |
| A4 | The audit log | Needed to investigate incidents and to replay sessions. |
| A5 | Execution resources (call count, time, outbound bandwidth) | Runaway loops and slow exfiltration. |

## 3. Actors and attacker capabilities

| ID | Actor | Capabilities assumed |
| --- | --- | --- |
| T1 | **Indirect prompt injector** | Controls content the agent reads: a web page, a file, an email, a database row. Cannot call the gateway directly. |
| T2 | **Fully manipulated agent** | Assume T1 has succeeded completely. The agent issues any sequence of syntactically valid tool calls with any arguments. ARS must hold even in this case. |
| T3 | **Low-privilege user** | Legitimately directs the agent, and tries to use the agent's broader capabilities to exceed their own permissions (confused deputy). |
| T4 | **Log tamperer** | Has write access to stored audit files after the fact. |

The central design assumption is **T2**: the model is not trusted. ARS does not try to make the model behave. It constrains what any model, however manipulated, can cause.

## 4. Trust boundaries

```text
  [ untrusted ]                    [ trusted ]                    [ simulated ]
  LLM agent      --- ToolCall ---> ARS gateway --- authorised --> tool executors
  tool output    <-- labelled ---  (policy, ledger, credentials,  (virtual fs, fake http,
  (web, files)                      audit)                        outbox, sqlite)
```

- **B1: Agent → Gateway.** Everything the agent sends is untrusted input: tool names, arguments and extra fields. `ToolCall` rejects unknown fields and validates identifiers.
- **B2: Tool output → Agent.** Everything a tool returns is labelled before the agent sees it. Unknown origin is labelled `TOP` (SECRET/UNTRUSTED).
- **B3: Gateway → Audit storage.** The log is written by the gateway and verified on open.

## 5. Security properties

| ID | Property | Threats | Mechanism | Status |
| --- | --- | --- | --- | --- |
| P1 | No call executes without an explicit policy grant | T2 | Default deny, single grant authority (ADR-002) | **Tested (Phase 0)** |
| P2 | Control failures never cause an allow | T2 | Fail closed (ADR-003) | **Tested (Phase 0)** |
| P3 | Every check that can prevent a side effect runs before it | T2 | Fixed stage order (ADR-001) | **Tested (Phase 0)** |
| P4 | No action executes unless its decision is durably logged first | T4 | Decision audited before execution | **Tested (Phase 0)** |
| P5 | Edits, deletions, insertions and reorderings of the audit log are detected | T4 | Hash chain (ADR-006) | **Tested (Phase 0)** |
| P6 | Raw tool output, free-text payload arguments and sensitive argument values never enter the audit log | T2, T4 | Output and payload fingerprints, key redaction | **Tested (Phase 0–1)** |
| P7 | File access stays within allowed roots, including via `..` and symlinks | T2 | Path resolution in VALIDATION (ADR-009) | **Tested (Phase 1)** |
| P8 | Read-only principals cannot modify the database | T2 | SQL allowlist plus engine-enforced read-only connection (ADR-009) | **Tested (Phase 1)** |
| P9 | The agent never exceeds the authority of the user it acts for | T3 | Explicit delegation, user × agent intersection (ADR-010) | **Tested (Phase 1)** |
| P10 | Data from a session that has read SECRET data cannot reach an external destination | T1, T2 | Coarse session taint plus egress check (ADR-004) | Phase 2 |
| P11 | Untrusted content cannot authorise actions | T1 | Only POLICY grants, from static policy; web content labelled UNTRUSTED | Partial: structural (Phase 0–1); end-to-end injection scenario in Phase 3 |
| P12 | The agent never holds tool credentials | T2 | Credential broker | Phase 2 |
| P13 | Call count, time and outbound bytes are bounded per session | T2 | Budget stage | Phase 2 |
| P14 | An approval cannot be reused for modified arguments | T2 | Approval bound to a canonical argument hash | Phase 4 |
| P15 | Outbound requests and emails reach only allowlisted destinations, with no disguised hosts or injected recipients | T2 | URL/email canonicalisation plus domain allowlists (ADR-009) | **Tested (Phase 1)** |

## 6. Out of scope

These are not defended against, and the project makes no claim that it does:

- **OS-level isolation.** ARS is not a sandbox. Tools are simulated (ADR-008).
- **Compromise of the gateway process or host.** An attacker with code execution in the gateway defeats it.
- **Whole-log rewrite and tail truncation** by an attacker with full write access to log storage. Requires external checkpoint anchoring, which is planned (ADR-006).
- **Paraphrased leaks in fine-grained mode.** The coarse session taint is sound against paraphrase. Any finer-grained tracking added later is not, unless it uses data handles (ADR-004).
- **Covert channels.** Timing, call-pattern or error-message channels.
- **Mislabelled sources.** If a secret file is configured as PUBLIC, the gateway will treat it as public.
- **Model-level defences.** ARS does not try to detect or prevent prompt injection inside the model. It limits what an injected model can do.

## 7. Assumptions

- The gateway is the only path from the agent to tools. An agent with a second, unmediated path to tools is out of scope.
- Policy and label configuration is written by a trusted operator.
- The clock and identifier sources are not attacker-controlled.
