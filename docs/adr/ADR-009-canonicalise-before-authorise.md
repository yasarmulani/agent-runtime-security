# ADR 009: Canonicalise Before Authorise, and Enforce Read-Only at the Engine

Title: ADR 009: Canonicalise Before Authorise, and Enforce Read-Only at the Engine

Document ID: ADR-009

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

Most allowlist bypasses exploit a difference between how the security check interprets a value and how the tool interprets it:

- `/workspace/docs/../../etc/passwd` passes a naive prefix check on `/workspace` but opens `/etc/passwd`.
- `/workspace/docs/shortcut/passwd`, where `shortcut -> /etc`, contains no `..` at all.
- `https://docs.example.com@evil.example/` looks like `docs.example.com` to a string match but connects to `evil.example`.
- `SELECT 1; DROP TABLE customers` starts with `SELECT`.
- `asha@example.com\nBcc: attacker@evil.example` passes a domain check on the first line.

## Problem

Ensure that the resource the policy authorises is exactly the resource the tool uses, and that a single parser bug does not by itself grant write access to the database.

## Decision

### One canonical form, used by policy and executor

The VALIDATION stage parses each raw argument into a canonical, typed object (`ars.tools.normalized`) and stores it in the request context. The POLICY stage authorises that object. The executor executes that object. Neither re-reads the raw arguments.

| Argument | Canonical form | Rejected outright |
| --- | --- | --- |
| File path | Absolute path with every `.`, `..` and symlink resolved, following POSIX `realpath` semantics | Relative paths, NUL, backslashes, over 4096 characters, symlink loops (over 40 hops), missing parents |
| URL | Lower-case scheme and host, IDNA-encoded, one trailing dot removed, fragment dropped | Non-http(s) schemes, userinfo, non-default ports, whitespace, control characters, backslashes, invalid DNS labels |
| Email recipient | One plain `local@domain`, domain lower-cased | Display names, multiple recipients, line breaks in recipient or subject |
| SQL | Exactly one statement, classified READ or WRITE by an allowlist over the parsed syntax tree | Multiple statements, DDL, PRAGMA, ATTACH/DETACH, transactions, `REPLACE`, unparseable input, dangerous functions |

Path containment is checked component by component (`/workspace-evil` is not inside `/workspace`). Domain wildcards (`*.example.com`) match proper subdomains only.

Schema validation is strict: no type coercion, no unknown keys. Error details give the field location and error type, never the submitted value, so a rejected argument cannot carry a secret into the decision record or the audit log.

### Read-only enforced by the database engine

The SQL classifier is the first layer. The second layer is independent of it: principals whose effective mode is `read_only` are served by a separate SQLite connection that has `PRAGMA query_only = ON` and an authoriser callback that refuses every write, schema change, PRAGMA and ATTACH. Because PRAGMA is refused, `query_only` cannot be switched off. Both connections refuse ATTACH and extension-loading functions, and `execute` rejects multiple statements.

`tests/unit/test_database.py` calls the database directly, bypassing the classifier, to prove this second layer holds on its own.

## Rejected Alternatives

### String checks on raw arguments

Rejected because every example in the Context section defeats them.

### Re-resolve paths inside the executor

Rejected because two resolutions create two chances to disagree. The executor uses the path that policy approved.

### Blocklist of dangerous SQL keywords

Rejected because blocklists fail open on syntax they did not anticipate. An allowlist fails closed.

### Trust the classifier alone for read-only access

Rejected because a parser bug would become a write-access bug. The engine-level layer limits the impact of a classifier bug to a denied query.

## Consequences

### Benefits

- Traversal, symlink escape, userinfo confusion, statement stacking and header injection are rejected or confined by construction.
- The read-only guarantee does not depend on one parser being correct.

### Tradeoffs

- Strict rules reject some legitimate inputs (non-default ports, `REPLACE INTO`, display-name email addresses). These are deliberate and can be relaxed by a later ADR if the evaluation shows a need.
- The canonical form is computed against the simulated filesystem. On a real filesystem, the gap between resolving a path and opening it is a race condition (TOCTOU), which would need `openat`/`O_NOFOLLOW`-style handling. Out of scope while tools are simulated (ADR-008).

## Future Considerations

- Fuzz the URL and SQL normalisers against the parsers real tools would use, to look for differential bugs.
- Carry the canonical form into the approval hash (Phase 4), so an approval covers exactly what will execute.
