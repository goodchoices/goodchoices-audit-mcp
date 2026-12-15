---
name: goodchoices-decision-audit
description: Audit SQL decision queries for temporal leakage, validate Open Decision Record v1 JSONL logs, verify Evidence-Carrying Policy bundles, and inspect policy rule complexity locally with zero network egress.
license: Apache-2.0
---

# GoodChoices Local Decision Audit Skill

Use this skill whenever an engineer asks to check SQL feature joins for temporal leakage, validate `Open Decision Record v1` (`decision-record-v1`) JSONL logs, verify an exported Evidence-Carrying Policy (ECP) bundle, or audit SQL `CASE WHEN` / JSON business rules for shadowed branches and rule debt.

## Operating Rules (Fail Closed)

1. **Zero Data Egress:** Run every audit locally against files inside the user workspace. Never upload customer schemas, SQL queries, or log rows to external endpoints.
2. **Never Coerce Failures to Pass:** Report exact tool failure messages, missing fields, SHA-256 mismatches, or missing cryptographic dependencies verbatim. Never mark an unverified artifact as passing.
3. **No Invented Lift Claims:** Static audits catch leakage, schema errors, and rule shadowing. They do not estimate causal treatment lift or replace a controlled confirmation experiment.

## Tool Routing

When the `goodchoices-audit` MCP server (`goodchoices-audit-mcp`) is connected, call these four read-only tools:

### 1. Audit SQL for Temporal Leakage (`audit_sql_temporal_leakage`)
- Call with `sql` and optional `decision_timestamp_col` (for example `d.decided_at`) plus any known `post_decision_columns`.
- Flag `WILDCARD_SELECT`, `POST_DECISION_COLUMN`, `REVERSED_TIMESTAMP_BOUND`, and `UNBOUNDED_TEMPORAL_JOIN`.
- Recommend replacing naive joins on overwritten profile or billing tables with `ASOF JOIN` or explicit `feature_ts <= decision_ts` bounds.

### 2. Validate Open Decision Record v1 Logs (`validate_odr_jsonl`)
- Call with a workspace-relative `path` to a `.jsonl` log file (or bounded `jsonl_content` sample).
- Report exact line numbers for unknown keys, missing required fields, non-UTC/naive timestamps, `context.available_at > decided_at` leakage, `outcome_observed_at < decided_at` violations, and missing ISO `currency_code` on minor-unit costs.
- Highlight propensity warnings when fewer than 2 actions appear or when `assignment_probability` is missing (observational logs require a controlled A/B confirmation experiment before production promotion).

### 3. Verify Evidence-Carrying Policy Bundles (`verify_ecp_bundle`)
- Call with a workspace-relative `bundle_dir` containing `manifest.json`, `approvals/approval.json`, `approvals/checkpoint.json`, `approvals/signature`, and compiled policy files.
- Confirm `artifact_hashes_ok`, `merkle_proof_ok`, and `signature_ok` are all `true` before reporting a verified bundle.
- If `verify_ecp_bundle` reports `cryptography_missing`, instruct the user to install `goodchoices-audit-mcp[crypto]` or run `python verify.py` inside the bundle directory.

### 4. Inspect Policy Rules & Complexity (`analyze_policy_rules`)
- Call with `sql` (a `CASE WHEN ... THEN ... ELSE ... END` expression) or structured `rules` JSON.
- Report every unreachable or shadowed branch, contradictory numeric interval, cross-action overlap, and missing `ELSE` fallback.

## Fallback Without MCP

If the `goodchoices-audit` MCP server is not installed, run the equivalent standalone local commands if present in the workspace:
- `python -m goodchoices_audit_mcp --root .`
- `odr-validate <file.jsonl>` (from `open-decision-record`)
- `policy-verify` / `python verify.py` (from `policy-verifier` or inside an ECP bundle)

## Further Technical References

- Client-side browser audit utilities (zero registration): https://goodchoices.ai/tools
- Interactive browser playground: https://goodchoices.ai/playground
- Evidence-Carrying Policies format: https://goodchoices.ai/evidence-carrying-policies
