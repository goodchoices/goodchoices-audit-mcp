"""Strict canonicalized workspace-root path confinement helpers (read-only)."""

from __future__ import annotations

from pathlib import Path

MAX_JSONL_BYTES = 10 * 1024 * 1024
MAX_BUNDLE_FILE_BYTES = 25 * 1024 * 1024
MAX_INLINE_TEXT_BYTES = 256 * 1024


def resolve_confined_path(
    raw_path: str,
    workspace_root: Path,
    *,
    expect_dir: bool = False,
) -> Path:
    """Resolve `raw_path` strictly inside `workspace_root`, rejecting escapes and symlinks."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Path argument must be a non-empty string.")
    if "\x00" in raw_path:
        raise ValueError("Path argument must not contain NUL bytes.")

    root_resolved = workspace_root.resolve(strict=True)
    candidate = Path(raw_path)
    joined = candidate if candidate.is_absolute() else (root_resolved / candidate)

    # Reject any symlink on or below workspace_root along the candidate chain
    current = joined
    while True:
        if current.is_symlink():
            raise ValueError(f"Refusing symlink path outside workspace root: {raw_path!r}")
        if current == root_resolved or current.parent == current:
            break
        current = current.parent

    resolved = joined.resolve(strict=False)
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(
            f"Refusing path outside workspace root ({root_resolved.name}): {raw_path!r}"
        ) from exc

    if expect_dir:
        if not resolved.is_dir():
            raise ValueError(f"Directory not found inside workspace root: {raw_path!r}")
    else:
        if not resolved.is_file():
            raise ValueError(f"File not found inside workspace root: {raw_path!r}")
    return resolved


def resolve_confined_member(bundle_root: Path, rel_member: str) -> Path:
    """Resolve a manifest relative path strictly inside `bundle_root`."""
    if not isinstance(rel_member, str) or not rel_member.strip():
        raise ValueError("Manifest relative path must be non-empty.")
    if "\x00" in rel_member or rel_member.startswith(("/", "\\")):
        raise ValueError(f"Invalid manifest relative path: {rel_member!r}")
    parts = Path(rel_member).parts
    if any(p in ("..", "") for p in parts):
        raise ValueError(f"Path traversal forbidden in manifest key: {rel_member!r}")

    bundle_resolved = bundle_root.resolve(strict=True)
    target = bundle_resolved / rel_member
    cur = target
    while cur != bundle_resolved and cur.parent != cur:
        if cur.is_symlink():
            raise ValueError(f"Symlink forbidden inside bundle: {rel_member!r}")
        cur = cur.parent
    resolved = target.resolve(strict=False)
    try:
        resolved.relative_to(bundle_resolved)
    except ValueError as exc:
        raise ValueError(f"Bundle member escapes bundle root: {rel_member!r}") from exc
    return resolved
