"""Offline Evidence-Carrying Policy (ECP) bundle verifier (`verify_ecp_bundle`)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from goodchoices_audit_mcp._path_guard import (
    MAX_BUNDLE_FILE_BYTES,
    resolve_confined_member,
    resolve_confined_path,
)

APPROVAL_DOMAIN_PREFIX = b"gc_apr1:"


def _sha256_confined_file(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_BUNDLE_FILE_BYTES:
        raise ValueError(f"Bundle file exceeds {MAX_BUNDLE_FILE_BYTES} byte limit: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def _rfc9162_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _verify_merkle_inclusion(
    leaf_hex: str,
    index: int,
    tree_size: int,
    proof: list[str],
    root_hex: str,
) -> bool:
    if index < 0 or index >= tree_size or tree_size <= 0:
        return False
    fn, sn = index, tree_size - 1
    try:
        r = bytes.fromhex(leaf_hex)
    except ValueError:
        return False
    for p_hex in proof:
        try:
            p = bytes.fromhex(p_hex)
        except ValueError:
            return False
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _rfc9162_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _rfc9162_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root_hex


def _verify_mldsa65_signature(
    public_key_b64: str,
    signature_b64: str,
    payload: bytes,
) -> tuple[bool, str]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        return (
            False,
            "cryptography_missing: install goodchoices-audit-mcp[crypto] for FIPS 204 ML-DSA-65 verification",
        )
    try:
        pub = MLDSA65PublicKey.from_public_bytes(_b64url_decode(public_key_b64))
        pub.verify(_b64url_decode(signature_b64), APPROVAL_DOMAIN_PREFIX + payload)
    except (InvalidSignature, ValueError, TypeError) as exc:
        return False, f"invalid_signature: {exc}"
    return True, "verified_mldsa65"


def _load_json_confined(bundle_root: Path, rel_path: str) -> dict[str, Any]:
    target = resolve_confined_member(bundle_root, rel_path)
    if not target.is_file():
        raise ValueError(f"Required bundle file missing: {rel_path}")
    size = target.stat().st_size
    if size > MAX_BUNDLE_FILE_BYTES:
        raise ValueError(f"Bundle JSON file exceeds size limit: {rel_path}")
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Bundle JSON file must be an object: {rel_path}")
    return raw


def verify_ecp_bundle(
    *,
    workspace_root: Path,
    bundle_dir: str,
) -> dict[str, Any]:
    """Verify an Evidence-Carrying Policy bundle strictly offline without executing bundle code."""
    root = resolve_confined_path(bundle_dir, workspace_root, expect_dir=True)
    failures: list[str] = []

    try:
        manifest = _load_json_confined(root, "manifest.json")
        approval_doc = _load_json_confined(root, "approvals/approval.json")
        sig_doc = _load_json_confined(root, "approvals/signature")
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        return {
            "tool": "verify_ecp_bundle",
            "bundle_dir": str(root.relative_to(workspace_root.resolve(strict=True)).as_posix()),
            "verified": False,
            "artifact_hashes_ok": False,
            "merkle_proof_ok": False,
            "signature_ok": False,
            "signature_status": "not_checked",
            "failures": [str(exc)],
            "next_step": "Inspect bundle structure: https://goodchoices.ai/evidence-carrying-policies",
        }

    # 1. Verify manifest.json file hashes
    files_map = manifest.get("files")
    artifact_hashes_ok = isinstance(files_map, dict) and len(files_map) > 0
    checked_files = 0
    if not isinstance(files_map, dict) or not files_map:
        failures.append("manifest.json must contain a non-empty 'files' mapping.")
    else:
        for rel_path, expected_sha in files_map.items():
            if not isinstance(rel_path, str) or not isinstance(expected_sha, str):
                artifact_hashes_ok = False
                failures.append("manifest.json contains non-string file hash entry.")
                continue
            try:
                member = resolve_confined_member(root, rel_path)
            except ValueError as exc:
                artifact_hashes_ok = False
                failures.append(str(exc))
                continue
            if not member.is_file():
                artifact_hashes_ok = False
                failures.append(f"Missing manifest artifact: {rel_path}")
                continue
            actual_sha = _sha256_confined_file(member)
            checked_files += 1
            if actual_sha != expected_sha:
                artifact_hashes_ok = False
                failures.append(f"SHA-256 mismatch for {rel_path}")

    # 2. Verify approval event artifact bindings
    event = approval_doc.get("event")
    if not isinstance(event, dict):
        artifact_hashes_ok = False
        failures.append("approvals/approval.json missing object 'event'.")
        event = {}

    for rel_name, event_key in (
        ("policy.sql", "sql_sha256"),
        ("policy.py", "python_sha256"),
        ("policy.json", "policy_ir_sha256"),
    ):
        expected_hash = event.get(event_key)
        try:
            member = resolve_confined_member(root, rel_name)
        except ValueError as exc:
            artifact_hashes_ok = False
            failures.append(str(exc))
            continue
        if not isinstance(expected_hash, str) or not member.is_file():
            artifact_hashes_ok = False
            failures.append(f"Missing '{rel_name}' or event binding '{event_key}'.")
            continue
        if _sha256_confined_file(member) != expected_hash:
            artifact_hashes_ok = False
            failures.append(f"Approval binding mismatch for {rel_name} ({event_key}).")

    # 3. Recompute RFC-9162 Merkle leaf + verify inclusion proof + ML-DSA-65 signature
    merkle_proof_ok = False
    signature_ok = False
    signature_status = "not_checked"
    if event:
        unsigned = {k: v for k, v in event.items() if k not in ("leaf_sha256", "signature")}
        payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        recomputed_leaf = hashlib.sha256(b"\x00" + payload).hexdigest()
        leaf_matches = recomputed_leaf == event.get("leaf_sha256")
        if not leaf_matches:
            failures.append("RFC-9162 Merkle leaf hash mismatch.")

        pub_b64 = sig_doc.get("public_key_b64")
        sig_b64 = event.get("signature")
        if isinstance(pub_b64, str) and isinstance(sig_b64, str):
            signature_ok, signature_status = _verify_mldsa65_signature(pub_b64, sig_b64, payload)
            if not signature_ok:
                failures.append(f"Approval signature check failed ({signature_status}).")
        else:
            signature_status = "missing_signature_or_public_key"
            failures.append("Missing 'public_key_b64' or event 'signature'.")

        cp_path = resolve_confined_member(root, "approvals/checkpoint.json")
        if cp_path.is_file():
            try:
                cp = _load_json_confined(root, "approvals/checkpoint.json")
                proof_raw = approval_doc.get("inclusion_proof", [])
                proof_list = (
                    [str(item) for item in proof_raw] if isinstance(proof_raw, list) else []
                )
                merkle_proof_ok = leaf_matches and _verify_merkle_inclusion(
                    str(event.get("leaf_sha256", "")),
                    int(event["seq_no"]),
                    int(cp["tree_size"]),
                    proof_list,
                    str(cp["root_sha256"]),
                )
            except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
                merkle_proof_ok = False
                failures.append(f"Checkpoint Merkle proof check failed: {exc}")
            if not merkle_proof_ok and leaf_matches:
                failures.append(
                    "RFC-9162 Merkle inclusion proof failed against approvals/checkpoint.json."
                )
        else:
            merkle_proof_ok = False
            failures.append("Missing approvals/checkpoint.json for Merkle inclusion verification.")

    verified = artifact_hashes_ok and merkle_proof_ok and signature_ok and len(failures) == 0
    return {
        "tool": "verify_ecp_bundle",
        "bundle_dir": str(root.relative_to(workspace_root.resolve(strict=True)).as_posix()),
        "verified": verified,
        "artifact_hashes_ok": artifact_hashes_ok,
        "checked_manifest_files": checked_files,
        "merkle_proof_ok": merkle_proof_ok,
        "signature_ok": signature_ok,
        "signature_status": signature_status,
        "failures": failures,
        "next_step": "Full 3-way fixture execution verifier: https://goodchoices.ai/evidence-carrying-policies",
    }
