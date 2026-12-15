"""Module entrypoint for `python -m goodchoices_audit_mcp`."""

from __future__ import annotations

from goodchoices_audit_mcp.server import main

if __name__ == "__main__":
    raise SystemExit(main())
