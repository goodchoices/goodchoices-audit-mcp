"""Read-only SQL temporal-leakage auditor (`audit_sql_temporal_leakage`)."""

from __future__ import annotations

import re
from typing import Any

from goodchoices_audit_mcp._path_guard import MAX_INLINE_TEXT_BYTES

DEFAULT_POST_DECISION_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        r"\b(?:[a-z_][a-z0-9_]*\.)?(?:canceled_at|cancelled_at|cancel_[a-z0-9_]+)\b",
        "cancellation outcome field",
    ),
    (r"\b(?:[a-z_][a-z0-9_]*\.)?(?:churned|churn_date|churn_[a-z0-9_]+)\b", "churn outcome field"),
    (
        r"\b(?:[a-z_][a-z0-9_]*\.)?(?:refunded_at|refund_[a-z0-9_]+|chargeback_[a-z0-9_]+)\b",
        "post-purchase refund/chargeback field",
    ),
    (
        r"\b(?:[a-z_][a-z0-9_]*\.)?(?:outcome_[a-z0-9_]+|realized_[a-z0-9_]+|closed_at|closedate|terminated_at)\b",
        "post-decision outcome timestamp/value",
    ),
    (
        r"\b(?:[a-z_][a-z0-9_]*\.)?(?:_fivetran_synced|system_modstamp|updated_at|modified_at|last_modified_at)\b",
        "mutable sync/overwrite timestamp",
    ),
)

_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_SELECT_CLAUSE_RE = re.compile(r"\bSELECT\b(.*?)\bFROM\b", re.IGNORECASE | re.DOTALL)
_WILDCARD_TOKEN_RE = re.compile(
    r"(?<![a-z0-9_(])(?:[a-z_][a-z0-9_]*\.\*|\*)(?![a-z0-9_)])", re.IGNORECASE
)
_JOIN_RE = re.compile(r"\b(?:LEFT|RIGHT|INNER|FULL|CROSS)?\s*JOIN\b", re.IGNORECASE)
_ASOF_JOIN_RE = re.compile(r"\bASOF\s+(?:LEFT\s+)?JOIN\b", re.IGNORECASE)
_DECISION_TS_BOUND_RE = re.compile(
    r"([a-z_][a-z0-9_.]*)\s*(<=|<|>|>=)\s*([a-z_][a-z0-9_.]*)",
    re.IGNORECASE,
)


def _strip_comments_and_literals(sql: str) -> str:
    no_block = _BLOCK_COMMENT_RE.sub(" ", sql)
    no_line = _LINE_COMMENT_RE.sub(" ", no_block)
    return _STRING_LITERAL_RE.sub("''", no_line)


def _tail_col_name(identifier: str) -> str:
    return identifier.strip().lower().split(".")[-1]


def _check_timestamp_bounds(
    cleaned: str,
    decision_ts_col: str | None,
    findings: list[dict[str, str]],
) -> bool:
    has_pit_guard = bool(_ASOF_JOIN_RE.search(cleaned))
    dec_tail = _tail_col_name(decision_ts_col) if decision_ts_col else None
    dec_hints = (
        {dec_tail}
        if dec_tail
        else {"decided_at", "decision_ts", "decision_at", "quote_created_date", "created_at"}
    )

    for left, op, right in _DECISION_TS_BOUND_RE.findall(cleaned):
        left_tail = _tail_col_name(left)
        right_tail = _tail_col_name(right)
        if right_tail in dec_hints and left_tail not in dec_hints:
            if op in ("<=", "<"):
                has_pit_guard = True
            elif op in (">", ">="):
                findings.append(
                    {
                        "severity": "high",
                        "code": "REVERSED_TIMESTAMP_BOUND",
                        "message": f"Feature timestamp '{left}' is compared with '{op}' against decision timestamp '{right}', pulling post-decision rows.",
                        "evidence": f"{left} {op} {right}",
                    }
                )
        elif left_tail in dec_hints and right_tail not in dec_hints:
            if op in (">=", ">"):
                has_pit_guard = True
            elif op in ("<", "<="):
                findings.append(
                    {
                        "severity": "high",
                        "code": "REVERSED_TIMESTAMP_BOUND",
                        "message": f"Decision timestamp '{left}' is compared with '{op}' against feature timestamp '{right}', pulling future state.",
                        "evidence": f"{left} {op} {right}",
                    }
                )
    return has_pit_guard


def audit_sql_temporal_leakage(
    sql: str,
    *,
    decision_timestamp_col: str | None = None,
    post_decision_columns: list[str] | None = None,
) -> dict[str, Any]:
    """Audit a SQL query for temporal leakage traps without executing SQL."""
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("'sql' must be a non-empty SQL query string.")
    if len(sql.encode("utf-8")) > MAX_INLINE_TEXT_BYTES:
        raise ValueError(f"'sql' exceeds maximum size of {MAX_INLINE_TEXT_BYTES} bytes.")

    cleaned = _strip_comments_and_literals(sql)
    findings: list[dict[str, str]] = []

    # 1. Wildcard SELECT * / alias.* check inside SELECT projection lists (ignoring COUNT(*))
    for select_match in _SELECT_CLAUSE_RE.finditer(cleaned):
        projection = select_match.group(1)
        for wc_match in _WILDCARD_TOKEN_RE.finditer(projection):
            findings.append(
                {
                    "severity": "high",
                    "code": "WILDCARD_SELECT",
                    "message": "Wildcard SELECT pulls overwritten and post-decision columns silently into decision features.",
                    "evidence": wc_match.group(0).strip(),
                }
            )

    # 2. Known post-decision or mutable sync column patterns
    seen_evidence: set[str] = set()
    for pattern, desc in DEFAULT_POST_DECISION_PATTERNS:
        for match in re.finditer(pattern, cleaned, re.IGNORECASE):
            token = match.group(0)
            key = token.lower()
            if key not in seen_evidence:
                seen_evidence.add(key)
                findings.append(
                    {
                        "severity": "high",
                        "code": "POST_DECISION_COLUMN",
                        "message": f"Column '{token}' matches a {desc} pattern and risks leaking post-decision information.",
                        "evidence": token,
                    }
                )

    # 3. Caller-declared post-decision columns
    if post_decision_columns is not None:
        if not isinstance(post_decision_columns, list) or not all(
            isinstance(c, str) and c.strip() for c in post_decision_columns
        ):
            raise ValueError("'post_decision_columns' must be a list of non-empty column names.")
        for col in post_decision_columns:
            col_re = re.compile(
                rf"\b(?:[a-z_][a-z0-9_]*\.)?{re.escape(col.strip())}\b", re.IGNORECASE
            )
            match = col_re.search(cleaned)
            if match and match.group(0).lower() not in seen_evidence:
                seen_evidence.add(match.group(0).lower())
                findings.append(
                    {
                        "severity": "high",
                        "code": "DECLARED_POST_DECISION_COLUMN",
                        "message": f"Declared post-decision column '{col}' is referenced in the SQL query.",
                        "evidence": match.group(0),
                    }
                )

    # 4. Timestamp comparison direction and missing point-in-time join bounds
    has_pit_guard = _check_timestamp_bounds(cleaned, decision_timestamp_col, findings)
    total_joins = len(_JOIN_RE.findall(cleaned))
    asof_joins = len(_ASOF_JOIN_RE.findall(cleaned))
    if total_joins > asof_joins and not has_pit_guard:
        findings.append(
            {
                "severity": "medium",
                "code": "UNBOUNDED_TEMPORAL_JOIN",
                "message": "Query contains JOIN clauses without an ASOF JOIN or an explicit feature_ts <= decision_ts point-in-time bound.",
                "evidence": f"joins={total_joins}, asof_joins={asof_joins}",
            }
        )

    severities = {f["severity"] for f in findings}
    if "high" in severities:
        risk = "high"
    elif "medium" in severities:
        risk = "medium"
    else:
        risk = "low"

    return {
        "tool": "audit_sql_temporal_leakage",
        "passed": len(findings) == 0,
        "leakage_risk": risk,
        "finding_count": len(findings),
        "has_point_in_time_guard": has_pit_guard,
        "findings": findings,
        "next_step": (
            "Interactive browser checker: https://goodchoices.ai/tools/temporal-leakage "
            "or run full local Four-Zone Time Verdict discovery across your database."
        ),
    }
