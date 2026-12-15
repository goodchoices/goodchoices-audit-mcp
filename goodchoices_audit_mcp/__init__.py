"""Standalone Apache-2.0 read-only local audit MCP server for GoodChoices artifacts.

Zero proprietary engine imports. Zero outbound network calls. Read-only local execution.
"""

from __future__ import annotations

from goodchoices_audit_mcp.server import MCP_PROTOCOL_VERSION, AuditMCPServer, main

__version__ = "1.0.0"

__all__ = ["MCP_PROTOCOL_VERSION", "AuditMCPServer", "__version__", "main"]
