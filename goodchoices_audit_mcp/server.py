"""Standalone zero-egress JSON-RPC 2.0 stdio MCP server (`goodchoices-audit-mcp`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from goodchoices_audit_mcp._ecp_audit import verify_ecp_bundle
from goodchoices_audit_mcp._odr_audit import validate_odr_jsonl
from goodchoices_audit_mcp._policy_rules_audit import analyze_policy_rules
from goodchoices_audit_mcp._sql_audit import audit_sql_temporal_leakage

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "goodchoices-audit-mcp"
SERVER_VERSION = "1.0.0"
MAX_LINE_BYTES = 512 * 1024

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_sql_temporal_leakage",
        "description": "Audit a SQL query for post-decision columns, wildcard SELECTs, reversed timestamp comparisons, and missing point-in-time ASOF/<= bounds without executing SQL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "SQL query text to audit."},
                "decision_timestamp_col": {
                    "type": "string",
                    "description": "Optional decision timestamp column name (e.g. d.decided_at).",
                },
                "post_decision_columns": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional extra column names known to occur after decision time.",
                },
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
    {
        "name": "validate_odr_jsonl",
        "description": "Validate a local Open Decision Record v1 JSONL file (inside workspace root) or inline sample against decision-record-v1 schema, timestamp ordering, and propensity support.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path to a local .jsonl file inside the configured workspace root.",
                },
                "jsonl_content": {
                    "type": "string",
                    "description": "Optional inline JSONL text (mutually exclusive with path).",
                },
                "max_records": {
                    "type": "integer",
                    "description": "Maximum records to validate (default 10000).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_ecp_bundle",
        "description": "Verify a local Evidence-Carrying Policy bundle directory offline: manifest SHA-256 hashes, approval artifact bindings, RFC-9162 Merkle inclusion proof, and FIPS 204 ML-DSA-65 signature.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_dir": {
                    "type": "string",
                    "description": "Relative path to an exported Evidence-Carrying Policy directory inside workspace root.",
                }
            },
            "required": ["bundle_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "analyze_policy_rules",
        "description": "Inspect SQL CASE WHEN expressions or structured JSON policy rules for shadowed/unreachable branches, contradictory bounds, overlapping action conflicts, missing ELSE fallback, and complexity debt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "SQL CASE WHEN ... THEN ... ELSE ... END expression.",
                },
                "rules": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Structured JSON rule list [{id, conditions, action}].",
                },
                "has_default_action": {
                    "type": "boolean",
                    "description": "For JSON rules, whether a fallback default action exists (default true).",
                },
            },
            "additionalProperties": False,
        },
    },
]


class AuditMCPServer:
    """Zero-dependency, zero-egress, read-only JSON-RPC 2.0 MCP server over stdio."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self._workspace_root = (workspace_root or Path.cwd()).resolve(strict=True)

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "audit_sql_temporal_leakage": lambda a: audit_sql_temporal_leakage(
                sql=a.get("sql", ""),
                decision_timestamp_col=a.get("decision_timestamp_col"),
                post_decision_columns=a.get("post_decision_columns"),
            ),
            "validate_odr_jsonl": lambda a: validate_odr_jsonl(
                workspace_root=self._workspace_root,
                path=a.get("path"),
                jsonl_content=a.get("jsonl_content"),
                max_records=a.get("max_records", 10_000),
            ),
            "verify_ecp_bundle": lambda a: verify_ecp_bundle(
                workspace_root=self._workspace_root,
                bundle_dir=a.get("bundle_dir", ""),
            ),
            "analyze_policy_rules": lambda a: analyze_policy_rules(
                sql=a.get("sql"),
                rules=a.get("rules"),
                has_default_action=a.get("has_default_action", True),
            ),
        }
        try:
            handler = handlers.get(name)
            if handler is None:
                raise KeyError(f"Unknown MCP tool: {name!r}")
            result_obj = handler(arguments)
        except (KeyError, ValueError, TypeError, OSError) as exc:
            return {
                "content": [{"type": "text", "text": str(exc)}],
                "isError": True,
            }
        return {
            "content": [{"type": "text", "text": json.dumps(result_obj, sort_keys=True)}],
            "isError": False,
        }

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        if request.get("jsonrpc") != "2.0":
            return self._error_response(
                request.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'."
            )
        method = request.get("method")
        req_id = request.get("id")
        is_notification = "id" not in request
        if not isinstance(method, str) or not method:
            return self._error_response(
                req_id, -32600, "Invalid Request: method must be a non-empty string."
            )
        if method.startswith("notifications/"):
            return None

        params = request.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return (
                None
                if is_notification
                else self._error_response(req_id, -32602, "Invalid params: must be an object.")
            )

        if method == "initialize":
            result: Any = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": MCP_TOOLS}
        elif method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return (
                    None
                    if is_notification
                    else self._error_response(
                        req_id, -32602, "tools/call requires string 'name' and object 'arguments'."
                    )
                )
            result = self._call_tool(tool_name, tool_args)
        else:
            return (
                None
                if is_notification
                else self._error_response(req_id, -32601, f"Method not found: {method}")
            )

        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def handle_line(self, line: str) -> dict[str, Any] | None:
        if not isinstance(line, str):
            return self._error_response(None, -32600, "Request line must be text.")
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            return self._error_response(
                None, -32600, f"Request exceeds maximum size of {MAX_LINE_BYTES} bytes."
            )
        stripped = line.strip()
        if not stripped:
            return None
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return self._error_response(None, -32700, f"Parse error: {exc}")
        if not isinstance(payload, dict):
            return self._error_response(
                None, -32600, "Invalid Request: top-level JSON must be an object."
            )
        return self.handle_request(payload)

    def serve_streams(self, stdin: TextIO, stdout: TextIO) -> None:
        for line in stdin:
            resp = self.handle_line(line)
            if resp is not None:
                stdout.write(json.dumps(resp, sort_keys=True) + "\n")
                stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="goodchoices-audit-mcp",
        description="Read-only local JSON-RPC 2.0 MCP server for SQL temporal leakage, ODR v1, ECP bundles, and policy rules.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path.cwd(),
        help="Workspace root directory to confine local file reads (default: current working directory).",
    )
    args = parser.parse_args(argv)
    server = AuditMCPServer(workspace_root=args.root)
    server.serve_streams(sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
