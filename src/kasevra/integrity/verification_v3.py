"""Independent V3 collection integrity verification."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kasevra.integrity.manifest_v3 import load_manifest_v3
from kasevra.integrity.verification import verify_v2_collection


def verify_v3_collection(collection: str | Path) -> dict[str, Any]:
    """Verify the V3 manifest and independently verify its evidence collection.

    V3 manifest validation checks the versioned cryptographic manifest
    structure and its embedded V2 parent relationship. V2 collection
    verification independently checks the on-disk V2 manifest and evidence
    files against their recorded sizes and SHA-256 digests.

    A matching digest establishes consistency with the supplied manifest.
    It does not independently prove authenticity, provenance, or custody.
    """
    root = Path(collection).expanduser().absolute()

    if root.is_symlink() or not root.is_dir():
        raise ValueError("Collection must be an existing, non-symlink directory")

    v2_report = verify_v2_collection(root)

    try:
        manifest_v3_path = root / "manifest-v3.json"
        if manifest_v3_path.is_symlink() or not manifest_v3_path.is_file():
            raise ValueError("V3 manifest is missing or is not a regular file")

        load_manifest_v3(manifest_v3_path)
    except Exception as exc:
        return {
            "format": "kasevra-verification-report-v3",
            "manifest_v3_integrity": "ERROR",
            "manifest_v3_error": f"{type(exc).__name__}: {exc}",
            "manifest_v2_integrity": v2_report.get("manifest_integrity", "ERROR"),
            "manifest_v2_error": v2_report.get("manifest_error"),
            "manifest_digest": v2_report.get("manifest_digest"),
            "file_results": v2_report.get("file_results", []),
            "summary": {
                **v2_report.get("summary", {}),
                "overall_status": "ERROR",
            },
            "scan_error": v2_report.get("scan_error"),
            "verified_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "limitations": v2_report.get("limitations", []),
        }

    v2_integrity = v2_report.get("manifest_integrity", "ERROR")
    v2_status = v2_report.get("summary", {}).get("overall_status", "ERROR")

    if v2_integrity != "PASS":
        overall_status = "ERROR"
    else:
        overall_status = v2_status

    return {
        "format": "kasevra-verification-report-v3",
        "manifest_v3_integrity": "PASS",
        "manifest_v3_error": None,
        "manifest_v2_integrity": v2_integrity,
        "manifest_v2_error": v2_report.get("manifest_error"),
        "manifest_digest": v2_report.get("manifest_digest"),
        "file_results": v2_report.get("file_results", []),
        "summary": {
            **v2_report.get("summary", {}),
            "overall_status": overall_status,
        },
        "scan_error": v2_report.get("scan_error"),
        "verified_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "limitations": v2_report.get("limitations", []),
    }
