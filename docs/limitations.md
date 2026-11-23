# Limitations and Non-Goals

Project: Agent Runtime Security (ARS)
Developed by: Yasar Mulani

This page lists what ARS does not do, does not yet do, or does only partially. It is kept current with every phase.

## By design (non-goals)

- **Not a sandbox.** ARS decides whether a tool call may run. It does not isolate processes. All tools are simulated ([ADR-008](adr/ADR-008-simulated-tools-not-a-sandbox.md)).
- **Not a prompt-injection detector.** ARS assumes the model may be fully manipulated and limits the consequences. It does not try to make the model resist injection.
- **Not a guarantee against covert channels.** Timing, call patterns and error messages can carry information.

## Known limitations of what exists today (Phase 1)

- **Audit truncation and full rewrite are undetectable** without external checkpoint anchoring. A test asserts the truncation limitation explicitly ([ADR-006](adr/ADR-006-tamper-evident-audit-log.md)).
- **Key-based redaction is incomplete.** A secret under an innocuous key name is not redacted. Raw tool output is never logged, which limits the impact.
- **Exception messages from stages appear in decision details.** Stage authors must not include secrets in exception messages.
- **Stages run sequentially.** Latency overhead has not been measured yet (Phase 3).
- **Per-call policy cannot stop multi-step exfiltration.** An agent may read a secret inside its allowed root and POST it to an allowed destination. `test_known_gap_policy_allows_reading_secrets_within_root` demonstrates this on purpose. The egress stage (Phase 2) closes it.
- **Strict normalisation rejects some legitimate inputs**: non-default ports, `REPLACE INTO`, display-name email addresses, multiple recipients ([ADR-009](adr/ADR-009-canonicalise-before-authorise.md)).
- **No roles or groups.** Every user's grants are written out in full ([ADR-010](adr/ADR-010-delegated-authority-as-intersection.md)).
- **Approval has no workflow yet.** Calls that need approval return `PENDING_APPROVAL` and never execute (Phase 4).
- **Path resolution races (TOCTOU)** are not modelled, because the filesystem is simulated and single-threaded.
- **Agent-written files are labelled TOP** (unknown origin) until Phase 2 labels them with the session label.

## Not yet implemented

| Capability | Planned phase |
| --- | --- |
| Session ledger, egress check, budgets, credential broker, canaries | 2 |
| Mock agent, attack and benign scenarios, metrics, `make eval` | 3 |
| Data handles, hash-bound approvals, execution and policy replay | 4 |
| Real-LLM adapter, MCP adapter | 5 |

## Expected limitations once implemented

- **Coarse session taint will block legitimate work** in sessions that have touched secret data. This will be measured as the false-block rate. Data handles (Phase 4) are the planned mitigation ([ADR-004](adr/ADR-004-security-labels-and-coarse-taint.md)).
- **Simulated tools model only the edge cases the scenarios need.** For example, real filesystem race conditions are not reproduced by the virtual filesystem.
- **Mislabelled sources are not detectable.** Label configuration is trusted.
