# goodchoices-audit-mcp

Apache-2.0 standalone stdio Model Context Protocol (MCP) server for local, zero-egress decision auditing inside AI coding agents (Claude Code, Cursor, Antigravity, Codex, and Windsurf).

This package uses only the Python standard library by default (with optional `cryptography` for FIPS 204 ML-DSA-65 signature verification), makes zero outbound network calls, never runs shell commands, and confines every file read to `--root <workspace_dir>`.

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

## Security Guarantees

- **Zero network egress:** No HTTP clients or sockets are imported or opened.
- **Strict workspace confinement:** Paths escaping `--root`, symlinks pointing outside `--root`, NUL bytes, and oversized payloads fail closed.
- **No code execution:** `verify_ecp_bundle` hashes and parses artifacts statically without importing or executing untrusted bundle Python code.

## Companion Resources

- Browser tools (zero signup, client-side only): https://goodchoices.ai/tools
- Interactive playground: https://goodchoices.ai/playground
- Evidence-Carrying Policies specification: https://goodchoices.ai/evidence-carrying-policies
