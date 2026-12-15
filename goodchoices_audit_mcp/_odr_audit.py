"""Streaming Open Decision Record v1 JSONL validator (`validate_odr_jsonl`)."""

from __future__ import annotations

import datetime
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from goodchoices_audit_mcp._path_guard import (
    MAX_INLINE_TEXT_BYTES,
    MAX_JSONL_BYTES,
    resolve_confined_path,
)

ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "decision_id",
        "decision_type",
        "decided_at",
        "subject",
        "context",
        "eligible_actions",
        "selected_action",
        "assignment_probability",
        "policy_version",
        "decision_maker",
        "reason",
        "experiment_id",
        "constraints_version",
        "expected_cost",
        "expected_cost_minor_units",
        "currency_code",
        "outcome_definition",
        "outcome_value",
        "outcome_observed_at",
    }
)

REQUIRED_KEYS = (
    "decision_id",
    "decision_type",
    "decided_at",
    "subject",
    "context",
    "eligible_actions",
    "selected_action",
    "policy_version",
    "decision_maker",
)

CURRENCY_CODE_RE = re.compile(r"\A\s*[A-Za-z]{3}\s*\Z")
ISO_DATETIME_TIME_RE = re.compile(r"[T ]\d{2}:\d{2}")
MAX_RETURNED_ERRORS = 50


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not allowed.")


def _is_finite_number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(float(value))


def _parse_iso_dt(value: Any, label: str) -> datetime.datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty ISO-8601 date-time string.")
    if not ISO_DATETIME_TIME_RE.search(value):
        raise ValueError(f"{label} must include a time component (ISO-8601 date-time): {value!r}")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"{label} is not a valid ISO-8601 date-time: {value!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{label} must include an explicit timezone offset or 'Z': {value!r}")
    return dt


def _validate_context_and_actions(
    record: dict[str, Any],
    decided_dt: datetime.datetime | None,
    errors: list[str],
) -> None:
    ctx = record.get("context")
    if not isinstance(ctx, dict):
        errors.append("Field 'context' must be a JSON object.")
    else:
        bad_ctx = sorted(set(ctx.keys()) - {"snapshot_ref", "available_at", "features"})
        if bad_ctx:
            errors.append(f"Unknown context keys: {', '.join(bad_ctx)}")
        if not isinstance(ctx.get("snapshot_ref"), str) or not ctx["snapshot_ref"].strip():
            errors.append("context.snapshot_ref must be a non-empty string.")
        if "available_at" not in ctx:
            errors.append("Missing required field 'context.available_at'.")
        else:
            try:
                avail_dt = _parse_iso_dt(ctx["available_at"], "context.available_at")
                if decided_dt is not None and avail_dt > decided_dt:
                    errors.append("Temporal leakage: context.available_at exceeds decided_at.")
            except ValueError as exc:
                errors.append(str(exc))
        if "features" in ctx and not isinstance(ctx["features"], dict):
            errors.append("context.features must be a JSON object.")

    elig = record.get("eligible_actions")
    if (
        not isinstance(elig, list)
        or len(elig) < 2
        or not all(isinstance(a, str) and a.strip() for a in elig)
    ):
        errors.append("eligible_actions must be a list of >= 2 non-empty strings.")
    else:
        if len(set(elig)) != len(elig):
            errors.append("eligible_actions must contain unique action names.")
        if isinstance(record.get("selected_action"), str) and record["selected_action"] not in elig:
            errors.append("selected_action must be present in eligible_actions.")


def _validate_optional_fields(
    record: dict[str, Any],
    decided_dt: datetime.datetime | None,
    errors: list[str],
) -> None:
    if "assignment_probability" in record and record["assignment_probability"] is not None:
        prob = record["assignment_probability"]
        if not _is_finite_number(prob) or not (0.0 < float(prob) <= 1.0):
            errors.append("assignment_probability must be a finite number in (0.0, 1.0] or null.")

    dm = record.get("decision_maker")
    if isinstance(dm, str):
        if not dm.strip():
            errors.append("decision_maker string must be non-empty.")
    elif isinstance(dm, dict):
        bad_dm = sorted(set(dm.keys()) - {"type", "role"})
        if bad_dm:
            errors.append(f"Unknown decision_maker keys: {', '.join(bad_dm)}")
        if dm.get("type") not in ("human", "system", "agent"):
            errors.append("decision_maker.type must be 'human', 'system', or 'agent'.")
        if not isinstance(dm.get("role"), str) or not dm["role"].strip():
            errors.append("decision_maker.role must be a non-empty string.")
    else:
        errors.append("decision_maker must be a non-empty string or {type, role} object.")

    for opt_str in ("reason", "experiment_id", "constraints_version", "outcome_definition"):
        if (
            opt_str in record
            and record[opt_str] is not None
            and not isinstance(record[opt_str], str)
        ):
            errors.append(f"Field '{opt_str}' must be a string or null.")

    if "expected_cost" in record and record["expected_cost"] is not None:
        ec = record["expected_cost"]
        if not _is_finite_number(ec) or float(ec) < 0.0:
            errors.append("expected_cost must be a finite number >= 0.0 or null.")

    minor_units = record.get("expected_cost_minor_units")
    if (
        "expected_cost_minor_units" in record
        and minor_units is not None
        and (type(minor_units) is not int or minor_units < 0)
    ):
        errors.append("expected_cost_minor_units must be a strict integer >= 0 or null.")

    currency = record.get("currency_code")
    if (
        "currency_code" in record
        and currency is not None
        and (not isinstance(currency, str) or not CURRENCY_CODE_RE.match(currency))
    ):
        errors.append("currency_code must be a 3-letter ISO currency code or null.")
    if type(minor_units) is int and (
        not isinstance(currency, str) or not CURRENCY_CODE_RE.match(currency)
    ):
        errors.append(
            "currency_code (3-letter ISO code) is required when expected_cost_minor_units is set."
        )

    if (
        "outcome_value" in record
        and record["outcome_value"] is not None
        and not _is_finite_number(record["outcome_value"])
    ):
        errors.append("outcome_value must be a finite number or null.")

    if "outcome_observed_at" in record and record["outcome_observed_at"] is not None:
        try:
            obs_dt = _parse_iso_dt(record["outcome_observed_at"], "outcome_observed_at")
            if decided_dt is not None and obs_dt < decided_dt:
                errors.append("Temporal order violation: outcome_observed_at precedes decided_at.")
        except ValueError as exc:
            errors.append(str(exc))


def validate_odr_record(record: Any) -> list[str]:
    """Validate one Open Decision Record v1 dict fail-closed."""
    if not isinstance(record, dict):
        return ["Record must be a JSON object."]

    errors: list[str] = []
    unknown = sorted(set(record.keys()) - ALLOWED_KEYS)
    if unknown:
        errors.append(f"Unknown top-level keys: {', '.join(unknown)}")
    if "schema_version" in record and record["schema_version"] != "decision-record-v1":
        errors.append(
            f"schema_version must equal 'decision-record-v1', got {record['schema_version']!r}"
        )
    for req in REQUIRED_KEYS:
        if req not in record:
            errors.append(f"Missing required field '{req}'.")
    for field in ("decision_id", "decision_type", "subject", "selected_action", "policy_version"):
        if field in record and (not isinstance(record[field], str) or not record[field].strip()):
            errors.append(f"Field '{field}' must be a non-empty string.")

    decided_dt: datetime.datetime | None = None
    if "decided_at" in record:
        try:
            decided_dt = _parse_iso_dt(record["decided_at"], "decided_at")
        except ValueError as exc:
            errors.append(str(exc))

    _validate_context_and_actions(record, decided_dt, errors)
    _validate_optional_fields(record, decided_dt, errors)
    return errors


def validate_odr_jsonl(
    *,
    workspace_root: Path,
    path: str | None = None,
    jsonl_content: str | None = None,
    max_records: int = 10_000,
) -> dict[str, Any]:
    """Stream and validate an Open Decision Record v1 JSONL file or bounded inline sample."""
    if bool(path) == bool(jsonl_content):
        raise ValueError("Provide exactly one of 'path' or 'jsonl_content'.")
    if (
        not isinstance(max_records, int)
        or isinstance(max_records, bool)
        or not (1 <= max_records <= 100_000)
    ):
        raise ValueError("'max_records' must be an integer between 1 and 100000.")

    records_checked = 0
    errors: list[str] = []
    action_counts: Counter[str] = Counter()
    logged_propensity_count = 0

    def _process_lines(lines_stream: Any) -> None:
        nonlocal records_checked, logged_propensity_count
        for line_no, raw_line in enumerate(lines_stream, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            if records_checked >= max_records:
                break
            records_checked += 1
            try:
                obj = json.loads(stripped, parse_constant=_reject_non_finite)
            except (json.JSONDecodeError, ValueError) as exc:
                errors.append(f"Line {line_no}: invalid JSON ({exc})")
                continue
            rec_errors = validate_odr_record(obj)
            for err in rec_errors:
                errors.append(f"Line {line_no}: {err}")
            if isinstance(obj, dict):
                act = obj.get("selected_action")
                if isinstance(act, str) and act.strip():
                    action_counts[act] += 1
                if _is_finite_number(obj.get("assignment_probability")):
                    logged_propensity_count += 1

    if path is not None:
        resolved = resolve_confined_path(path, workspace_root, expect_dir=False)
        size = resolved.stat().st_size
        if size > MAX_JSONL_BYTES:
            raise ValueError(
                f"JSONL file exceeds {MAX_JSONL_BYTES} byte safety limit ({size} bytes)."
            )
        source_label = str(resolved.relative_to(workspace_root.resolve(strict=True)).as_posix())
        with resolved.open("r", encoding="utf-8") as fh:
            _process_lines(fh)
    else:
        if not isinstance(jsonl_content, str):
            raise ValueError("'jsonl_content' must be a string.")
        if len(jsonl_content.encode("utf-8")) > MAX_INLINE_TEXT_BYTES:
            raise ValueError(f"'jsonl_content' exceeds {MAX_INLINE_TEXT_BYTES} byte limit.")
        source_label = "<inline>"
        _process_lines(jsonl_content.splitlines())

    if records_checked == 0:
        errors.append("No non-empty JSONL records found.")

    warnings: list[str] = []
    if records_checked > 0 and len(action_counts) < 2:
        warnings.append(
            "Degenerate action support: fewer than 2 distinct selected_action values observed (causal overlap requires variation)."
        )
    if records_checked > 0 and logged_propensity_count == 0:
        warnings.append(
            "No logged assignment_probability values found; observational datasets require a controlled confirmation experiment before production promotion."
        )

    return {
        "tool": "validate_odr_jsonl",
        "source": source_label,
        "valid": len(errors) == 0,
        "records_checked": records_checked,
        "error_count": len(errors),
        "errors": errors[:MAX_RETURNED_ERRORS],
        "errors_truncated": len(errors) > MAX_RETURNED_ERRORS,
        "action_distribution": dict(sorted(action_counts.items())),
        "logged_propensity_records": logged_propensity_count,
        "warnings": warnings,
        "next_step": "Browser validator & schema docs: https://goodchoices.ai/tools/odr-validator",
    }
