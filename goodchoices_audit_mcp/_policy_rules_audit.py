"""Read-only SQL CASE WHEN and JSON policy rule complexity/shadowing analyzer."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

from goodchoices_audit_mcp._path_guard import MAX_INLINE_TEXT_BYTES

_CASE_BLOCK_RE = re.compile(r"\bCASE\b(.*?)\bEND\b", re.IGNORECASE | re.DOTALL)
_WHEN_THEN_RE = re.compile(
    r"\bWHEN\b(.*?)\bTHEN\b(.*?)(?=\bWHEN\b|\bELSE\b|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_ELSE_RE = re.compile(r"\bELSE\b(.*?)\Z", re.IGNORECASE | re.DOTALL)
_ATOMIC_COND_RE = re.compile(
    r"^\s*([a-z_][a-z0-9_.]*)\s*(>=|<=|!=|<>|=|>|<)\s*(-?\d+(?:\.\d+)?|'[^']*')\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _ParsedCond:
    column: str
    op: str
    value: float | str


@dataclass(frozen=True)
class _ParsedRule:
    rule_id: str
    action: str
    raw_predicate: str
    conditions: tuple[_ParsedCond, ...]


def _parse_numeric_or_str(raw: str) -> float | str:
    stripped = raw.strip()
    if stripped.startswith("'") and stripped.endswith("'"):
        return stripped[1:-1]
    val = float(stripped)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite threshold value: {raw!r}")
    return val


def _parse_sql_rules(sql: str) -> tuple[list[_ParsedRule], bool]:
    match = _CASE_BLOCK_RE.search(sql)
    if not match:
        raise ValueError("SQL input must contain a CASE WHEN ... THEN ... END expression.")
    body = match.group(1)
    else_match = _ELSE_RE.search(body)
    has_else = else_match is not None
    rules_body = body[: else_match.start()] if else_match else body

    rules: list[_ParsedRule] = []
    for idx, (when_raw, then_raw) in enumerate(_WHEN_THEN_RE.findall(rules_body), start=1):
        pred_clean = " ".join(when_raw.strip().split())
        action_clean = then_raw.strip().strip("'").strip('"')
        parts = re.split(r"\bAND\b", pred_clean, flags=re.IGNORECASE)
        parsed_conds: list[_ParsedCond] = []
        for part in parts:
            m = _ATOMIC_COND_RE.match(part)
            if m:
                col, op, val_raw = m.group(1).lower(), m.group(2), m.group(3)
                if op == "<>":
                    op = "!="
                parsed_conds.append(_ParsedCond(col, op, _parse_numeric_or_str(val_raw)))
        rules.append(_ParsedRule(f"rule_{idx}", action_clean, pred_clean, tuple(parsed_conds)))
    return rules, has_else


def _parse_json_rules(
    raw_rules: list[Any], has_default_action: bool
) -> tuple[list[_ParsedRule], bool]:
    rules: list[_ParsedRule] = []
    for idx, entry in enumerate(raw_rules, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule at index {idx - 1} must be an object.")
        rule_id = str(entry.get("id") or f"rule_{idx}")
        action = str(entry.get("action") or "").strip()
        if not action:
            raise ValueError(f"Rule '{rule_id}' requires a non-empty 'action'.")
        raw_conds = entry.get("conditions", [])
        if not isinstance(raw_conds, list):
            raise ValueError(f"Rule '{rule_id}' field 'conditions' must be a list.")
        parsed_conds: list[_ParsedCond] = []
        raw_parts: list[str] = []
        for cond in raw_conds:
            if not isinstance(cond, dict):
                raise ValueError(f"Rule '{rule_id}' contains a non-object condition.")
            col = str(cond.get("column") or "").strip().lower()
            op = str(cond.get("op") or "").strip()
            val = cond.get("value")
            if not col or op not in (
                ">=",
                "<=",
                ">",
                "<",
                "=",
                "!=",
                "gte",
                "lte",
                "gt",
                "lt",
                "eq",
                "neq",
            ):
                raise ValueError(f"Rule '{rule_id}' has unsupported condition column/op.")
            op_map = {"gte": ">=", "lte": "<=", "gt": ">", "lt": "<", "eq": "=", "neq": "!="}
            norm_op = op_map.get(op, op)
            norm_val: float | str
            if type(val) in (int, float) and math.isfinite(float(val)):
                norm_val = float(val)
            elif isinstance(val, str):
                norm_val = val
            else:
                raise ValueError(
                    f"Rule '{rule_id}' condition value must be a finite number or string."
                )
            parsed_conds.append(_ParsedCond(col, norm_op, norm_val))
            raw_parts.append(f"{col} {norm_op} {norm_val}")
        rules.append(_ParsedRule(rule_id, action, " AND ".join(raw_parts), tuple(parsed_conds)))
    return rules, has_default_action


def _numeric_interval(conds: tuple[_ParsedCond, ...]) -> dict[str, tuple[float, bool, float, bool]]:
    """Compute per-column numeric interval (lo, lo_inc, hi, hi_inc) for AND-ed conditions."""
    bounds: dict[str, tuple[float, bool, float, bool]] = {}
    for c in conds:
        if not isinstance(c.value, float):
            continue
        lo, lo_inc, hi, hi_inc = bounds.get(c.column, (-math.inf, False, math.inf, False))
        v = c.value
        if c.op == ">":
            if v > lo or (v == lo and lo_inc):
                lo, lo_inc = v, False
        elif c.op == ">=":
            if v > lo:
                lo, lo_inc = v, True
        elif c.op == "<":
            if v < hi or (v == hi and hi_inc):
                hi, hi_inc = v, False
        elif c.op == "<=":
            if v < hi:
                hi, hi_inc = v, True
        elif c.op == "=":
            if v > lo:
                lo, lo_inc = v, True
            if v < hi:
                hi, hi_inc = v, True
        bounds[c.column] = (lo, lo_inc, hi, hi_inc)
    return bounds


def _is_empty_interval(lo: float, lo_inc: bool, hi: float, hi_inc: bool) -> bool:
    if lo > hi:
        return True
    return lo == hi and not (lo_inc and hi_inc)


def _interval_subsumes(
    earlier: tuple[float, bool, float, bool],
    later: tuple[float, bool, float, bool],
) -> bool:
    e_lo, e_lo_inc, e_hi, e_hi_inc = earlier
    l_lo, l_lo_inc, l_hi, l_hi_inc = later
    lo_ok = (e_lo < l_lo) or (e_lo == l_lo and (e_lo_inc or not l_lo_inc))
    hi_ok = (e_hi > l_hi) or (e_hi == l_hi and (e_hi_inc or not l_hi_inc))
    return lo_ok and hi_ok


def _rule_shadows(earlier: _ParsedRule, later: _ParsedRule) -> bool:
    if earlier.raw_predicate.lower() == later.raw_predicate.lower() and earlier.raw_predicate:
        return True
    if not earlier.conditions or not later.conditions:
        return False
    e_bounds = _numeric_interval(earlier.conditions)
    l_bounds = _numeric_interval(later.conditions)
    if not e_bounds:
        return False
    # Every numeric constraint in `earlier` must subsume `later`, and `earlier` cannot require extra non-numeric checks absent in `later`
    e_non_num = {
        (c.column, c.op, c.value) for c in earlier.conditions if not isinstance(c.value, float)
    }
    l_non_num = {
        (c.column, c.op, c.value) for c in later.conditions if not isinstance(c.value, float)
    }
    if not e_non_num.issubset(l_non_num):
        return False
    for col, e_iv in e_bounds.items():
        if col not in l_bounds:
            return False
        if not _interval_subsumes(e_iv, l_bounds[col]):
            return False
    return True


def _rules_overlap_conflict(r1: _ParsedRule, r2: _ParsedRule) -> bool:
    if r1.action == r2.action or not r1.conditions or not r2.conditions:
        return False
    b1 = _numeric_interval(r1.conditions)
    b2 = _numeric_interval(r2.conditions)
    shared = set(b1.keys()) & set(b2.keys())
    if not shared:
        return False
    for col in shared:
        lo1, li1, hi1, ri1 = b1[col]
        lo2, li2, hi2, ri2 = b2[col]
        lo, lo_inc = (lo1, li1) if lo1 > lo2 else ((lo2, li2) if lo2 > lo1 else (lo1, li1 and li2))
        hi, hi_inc = (hi1, ri1) if hi1 < hi2 else ((hi2, ri2) if hi2 < hi1 else (hi1, ri1 and ri2))
        if _is_empty_interval(lo, lo_inc, hi, hi_inc):
            return False
    return True


def analyze_policy_rules(
    *,
    sql: str | None = None,
    rules: list[Any] | None = None,
    has_default_action: bool = True,
) -> dict[str, Any]:
    """Analyze SQL CASE WHEN or structured JSON policy rules for reachability and debt."""
    if bool(sql) == (rules is not None):
        raise ValueError("Provide exactly one of 'sql' or 'rules'.")
    if sql is not None:
        if not isinstance(sql, str) or not sql.strip():
            raise ValueError("'sql' must be a non-empty string.")
        if len(sql.encode("utf-8")) > MAX_INLINE_TEXT_BYTES:
            raise ValueError(f"'sql' exceeds {MAX_INLINE_TEXT_BYTES} byte limit.")
        parsed_rules, has_else = _parse_sql_rules(sql)
    else:
        if not isinstance(rules, list):
            raise ValueError("'rules' must be a list of rule objects.")
        parsed_rules, has_else = _parse_json_rules(rules, bool(has_default_action))

    unreachable: list[dict[str, str]] = []
    overlapping: list[dict[str, str]] = []

    for idx, rule in enumerate(parsed_rules):
        bounds = _numeric_interval(rule.conditions)
        contradictory_cols = [col for col, iv in bounds.items() if _is_empty_interval(*iv)]
        if contradictory_cols:
            unreachable.append(
                {
                    "rule_id": rule.rule_id,
                    "reason": f"Contradictory numeric bounds on column(s): {', '.join(sorted(contradictory_cols))}",
                }
            )
            continue
        for earlier in parsed_rules[:idx]:
            if _rule_shadows(earlier, rule):
                unreachable.append(
                    {
                        "rule_id": rule.rule_id,
                        "reason": f"Shadowed by earlier rule '{earlier.rule_id}' ({earlier.raw_predicate}).",
                    }
                )
                break
            if _rules_overlap_conflict(earlier, rule):
                overlapping.append(
                    {
                        "earlier_rule_id": earlier.rule_id,
                        "later_rule_id": rule.rule_id,
                        "detail": f"Overlapping numeric predicates assign different actions ('{earlier.action}' vs '{rule.action}').",
                    }
                )

    distinct_cols = sorted({c.column for r in parsed_rules for c in r.conditions})
    distinct_actions = sorted({r.action for r in parsed_rules if r.action})
    max_conds = max((len(r.conditions) for r in parsed_rules), default=0)
    rule_count = len(parsed_rules)
    if rule_count > 12 or max_conds > 4:
        grade = "high_debt"
    elif rule_count > 6 or max_conds > 2 or overlapping:
        grade = "moderate_debt"
    else:
        grade = "compact"

    passed = has_else and len(unreachable) == 0 and rule_count > 0
    return {
        "tool": "analyze_policy_rules",
        "passed": passed,
        "rule_count": rule_count,
        "has_else_fallback": has_else,
        "max_conditions_per_rule": max_conds,
        "distinct_columns": distinct_cols,
        "distinct_actions": distinct_actions,
        "complexity_grade": grade,
        "unreachable_rules": unreachable,
        "overlapping_conflicts": overlapping,
        "next_step": "Interactive policy complexity & SQL verifier tools: https://goodchoices.ai/tools/policy-complexity",
    }
