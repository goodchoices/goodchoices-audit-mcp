# goodchoices-audit-mcp

Apache-2.0 standalone stdio Model Context Protocol (MCP) server for local, zero-egress decision auditing inside AI coding agents (Claude Code, Cursor, Antigravity, Codex, and Windsurf).

## ELI5: The problem in plain English

AI coding agents write SQL queries and discount or retention rules fast, but they regularly introduce subtle bugs that corrupt analytics and pricing models:

- Joining a table with `SELECT *` and accidentally pulling `canceled_at`, `refund_amount`, or `_fivetran_synced` into historical features (leaking the future).
- Writing a join without an `ASOF` or `<=` point-in-time bound, so the query peeks at updated account statuses.
- Stacking SQL `CASE WHEN` discount tiers where an earlier branch swallows a later rule, or omitting an `ELSE` fallback.

`goodchoices-audit-mcp` connects to your local AI coding agent over stdio MCP so the agent checks your SQL, decision logs, rule trees, and signed policy bundles before you open a pull request.

## Concrete gains for your team

- **Catch time-travel SQL bugs before code review:** Flag `SELECT *`, post-decision columns, reversed timestamp comparisons (`feature_ts > decision_ts`), and missing point-in-time join bounds automatically inside your editor.
- **Spot shadowed or conflicting business rules:** Audit SQL `CASE WHEN` expressions and JSON rule sets for dead branches, overlapping action conflicts, missing fallbacks, and rule complexity debt.
- **Verify decision logs and policy bundles locally:** Validate Open Decision Record v1 JSONL logs and verify Evidence-Carrying Policy manifests, RFC-9162 Merkle proofs, and FIPS 204 ML-DSA-65 signatures offline.
- **Safe for sensitive repositories:** The server uses the Python standard library by default (with optional `cryptography` for ML-DSA-65 signatures), makes zero outbound network calls, runs no shell commands, and confines every file read inside `--root <workspace_dir>`.

## Tools Exposed

1. `audit_sql_temporal_leakage`: Flags wildcard `SELECT *` projections, post-decision outcome columns (`canceled_at`, `refund_*`, `_fivetran_synced`, `system_modstamp`), reversed timestamp comparisons (`feature_ts > decision_ts`), and joins missing `ASOF` or `<=` point-in-time bounds.
2. `validate_odr_jsonl`: Validates local `Open Decision Record v1` (`decision-record-v1`) JSONL logs against schema keys, timezone-aware timestamps, temporal ordering (`context.available_at <= decided_at`), and action propensity variation.
3. `verify_ecp_bundle`: Verifies local Evidence-Carrying Policy bundle directories offline: `manifest.json` SHA-256 hashes, `policy.{sql,py,json}` approval bindings, RFC-9162 Merkle inclusion proofs, and FIPS 204 ML-DSA-65 signatures.
4. `analyze_policy_rules`: Inspects SQL `CASE WHEN` expressions or JSON rule lists for shadowed or contradictory branches, overlapping action conflicts, missing `ELSE` fallbacks, and rule complexity debt.

## Quickstart (Local Repo Checkout)

```bash
python -m goodchoices_audit_mcp --root /path/to/your/workspace
```

Install locally from a checkout (add `[crypto]` to enable FIPS 204 ML-DSA-65 signature checks in `verify_ecp_bundle`):

```bash
pip install -e ".[crypto]"
goodchoices-audit-mcp --root .
```

Ready-to-use client configuration snippets are included under `configs/` for Antigravity (`configs/antigravity.json`), Claude Desktop (`configs/claude_desktop.json`), Codex (`configs/codex.toml`), and Cursor (`configs/cursor.json`).

## Security Guarantees

- **Zero network egress:** The package imports and opens no HTTP clients or sockets.
- **Strict workspace confinement:** Paths escaping `--root`, symlinks pointing outside `--root`, NUL bytes, and oversized payloads fail closed.
- **No dynamic code execution:** `verify_ecp_bundle` hashes and parses artifacts statically without importing or executing untrusted bundle Python code.

## Companion Resources

- Browser tools (zero signup, client-side only): https://goodchoices.ai/tools
- Interactive playground: https://goodchoices.ai/playground
- Evidence-Carrying Policies specification: https://goodchoices.ai/evidence-carrying-policies

License: Apache-2.0.
