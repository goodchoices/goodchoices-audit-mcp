"""Standalone stdlib unittest suite for goodchoices-audit-mcp."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from goodchoices_audit_mcp.server import MCP_PROTOCOL_VERSION, AuditMCPServer


class TestAuditMCPServer(unittest.TestCase):
    def test_initialize_and_list_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = AuditMCPServer(workspace_root=Path(tmp))
            init = server.handle_line(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            )
            if init is None:
                self.fail("Expected initialize response")
            self.assertEqual(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

            listed = server.handle_line(
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            )
            if listed is None:
                self.fail("Expected tools/list response")
            names = {tool["name"] for tool in listed["result"]["tools"]}
            self.assertEqual(
                names,
                {
                    "audit_sql_temporal_leakage",
                    "validate_odr_jsonl",
                    "verify_ecp_bundle",
                    "analyze_policy_rules",
                },
            )

    def test_sql_leakage_and_policy_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = AuditMCPServer(workspace_root=Path(tmp))
            bad_sql = server.handle_line(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "audit_sql_temporal_leakage",
                            "arguments": {
                                "sql": "SELECT d.id, s.canceled_at FROM decisions d JOIN subs s ON d.id = s.id WHERE s._fivetran_synced > d.decided_at",
                                "decision_timestamp_col": "d.decided_at",
                            },
                        },
                    }
                )
            )
            if bad_sql is None:
                self.fail("Expected audit_sql_temporal_leakage response")
            payload = json.loads(bad_sql["result"]["content"][0]["text"])
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["leakage_risk"], "high")

            rules = server.handle_line(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "analyze_policy_rules",
                            "arguments": {
                                "sql": "CASE WHEN x >= 5 THEN 'a' WHEN x >= 10 THEN 'b' ELSE 'c' END"
                            },
                        },
                    }
                )
            )
            if rules is None:
                self.fail("Expected analyze_policy_rules response")
            rules_payload = json.loads(rules["result"]["content"][0]["text"])
            self.assertFalse(rules_payload["passed"])
            self.assertEqual(len(rules_payload["unreachable_rules"]), 1)

    def test_path_traversal_blocked_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            (Path(tmp) / "outside.jsonl").write_text("{}\n", encoding="utf-8")
            server = AuditMCPServer(workspace_root=root)
            resp = server.handle_line(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "validate_odr_jsonl",
                            "arguments": {"path": "../outside.jsonl"},
                        },
                    }
                )
            )
            if resp is None:
                self.fail("Expected error response")
            self.assertTrue(resp["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
