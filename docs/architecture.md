# Architecture

Project: Agent Runtime Security (ARS)
Developed by: Yasar Mulani

## Request pipeline

Every tool call follows one path. The order is fixed in code (`ars.core.types.PRE_EXECUTION_ORDER`) and enforced when the gateway is constructed ([ADR-001](adr/ADR-001-pipeline-stage-order.md)).

```mermaid
flowchart TD
    A[LLM agent] -->|ToolCall| ID[1. Identity and delegation]
    ID --> V[2. Argument validation]
    V --> P[3. Policy]
    P -->|grant| B
    P -->|require approval| AP[4. Human approval]
    AP -->|approved| B[5. Budget]
    B --> E[6. Egress check]
    E --> C[7. Credential broker]
    C --> X[Executor: simulated tool]
    X --> RL[Response labelling]
    RL --> LU[Ledger update]
    LU -->|labelled output| A

    L[(Session provenance ledger)]
    LU -. writes .-> L
    L -. reads .-> E

    ID & V & P & AP & B & E & C -->|deny| R[Reject]

    AU[(Append-only audit log)]
    R -.-> AU
    X -.-> AU
    P -.-> AU
```

Two details matter:

- **The ledger is read before execution and written after it.** The egress check consults what the session has already seen. It runs before the executor, so a leak is prevented rather than recorded afterwards.
- **Every stage writes to the audit log**, not only the ones drawn with an edge. The diagram shows three edges to keep it readable.

## One request, step by step

Example: an agent that has already read `secrets.env` calls `http_post("https://external.example", body)`.

| Step | Stage | What happens | Phase |
| --- | --- | --- | --- |
| 0 | Gateway | `REQUEST_RECEIVED` is audited. Sensitive keys in the arguments are redacted before hashing. | 0 |
| 1 | Identity | Checks that `alice` and `assistant` exist and that alice has delegated to assistant. | 1 ✅ |
| 2 | Validation | Parses the URL, rejects userinfo and odd ports, lower-cases and IDNA-encodes the host. | 1 ✅ |
| 3 | Policy | `http_post` to this host is granted to both alice and assistant, payload within `max_bytes` → `GRANT`. | 1 ✅ |
| 4 | Approval | Skipped: policy did not request approval. | 4 |
| 5 | Budget | Call count and outbound byte budget still have room → `CONTINUE`. | 2 |
| 6 | Egress | Session label is `SECRET/TRUSTED` (from `secrets.env`). The destination accepts `PUBLIC` only → `DENY egress_blocked`. | 2 |
| 7 | Gateway | `DECISION` (deny) is audited. The executor is never called. The agent receives the decision and no output. | 0 |

If step 6 had passed, the gateway would audit the decision, run the executor, audit a fingerprint of the output (hash, size, label — never the content), label the output, update the ledger and return the labelled output.

## The tool catalogue

`ars/tools/catalog.py` is the single source of truth for tools. For each tool it defines a strict argument schema, a category, and which policy constraints apply. The validator, the policy loader and the executor all read it.

| Tool | Category | Output label |
| --- | --- | --- |
| `read_file` | file_read | The file's configured label |
| `write_file` | file_write | PUBLIC/TRUSTED receipt |
| `http_get` | network_read | PUBLIC/UNTRUSTED (web content) |
| `http_post` | network_send (egress) | PUBLIC/TRUSTED receipt |
| `send_email` | message_send (egress) | PUBLIC/TRUSTED receipt |
| `sql_query` | database | The database's label (INTERNAL/TRUSTED in the demo) |

## Signals and verdicts

Stages return signals; the pipeline turns them into a verdict ([ADR-002](adr/ADR-002-default-deny-single-grant-authority.md)).

| Signal | Who may emit | Effect |
| --- | --- | --- |
| `CONTINUE` | any | No objection. Grants nothing. |
| `GRANT` | POLICY only | Authorises the call. |
| `REQUIRE_APPROVAL` | POLICY (conditional grant) or any stage (halt) | Needs a human. |
| `APPROVED` | APPROVAL only | Satisfies an outstanding approval. |
| `DENY` | any | Final refusal. |

No grant results in `DENY default_deny`. An exception, a wrong return type or a signal emitted by the wrong stage results in a denial ([ADR-003](adr/ADR-003-fail-closed-error-semantics.md)).

## Components and status

| Component | Module | Status |
| --- | --- | --- |
| Core types, labels, canonical hashing, clocks | `ars.core` | Phase 0 ✅ |
| Gateway pipeline | `ars.gateway` | Phase 0 ✅ |
| Audit log, sinks, redaction | `ars.audit` | Phase 0 ✅ |
| Simulated tools, tool catalogue, executor | `ars.tools` | Phase 1 ✅ |
| Validation and canonicalisation | `ars.validation` | Phase 1 ✅ |
| Identity, delegation and policy engine | `ars.policy` | Phase 1 ✅ |
| Gateway assembly | `ars.runtime.build_gateway` | Phase 1 ✅ |
| Ledger, egress, budgets, credential broker | `ars.flow`, `ars.budget`, `ars.credentials` | Phase 2 |
| Mock agent, scenarios, evaluation | `agents/`, `scenarios/`, `eval/` | Phase 3 |
| Data handles, approvals, replay | `ars.flow`, `ars.approval`, `ars.replay` | Phase 4 |
