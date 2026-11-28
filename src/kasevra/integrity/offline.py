"""Portable offline verification reports for KASEVRA V3 collections."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from kasevra.integrity.verification_v3 import verify_v3_collection

OFFLINE_REPORT_FORMAT = "kasevra-offline-verification-report-v1"
MAX_REPORT_BYTES = 16 * 1024 * 1024


class OfflineVerificationError(Exception):
    """Raised when an offline verification report cannot be safely persisted."""


def write_offline_report(
    report: dict[str, Any],
    output: str | os.PathLike[str],
) -> Path:
    """Write a JSON verification report without following or overwriting a path."""
    if not isinstance(report, dict):
        raise TypeError("report must be a dictionary")

    try:
        payload = (
            json.dumps(
                report,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise OfflineVerificationError("Report is not JSON serializable") from exc

    if len(payload) > MAX_REPORT_BYTES:
        raise OfflineVerificationError("Offline report exceeds the size limit")

    target = Path(output).expanduser()
    if target.is_symlink():
        raise OfflineVerificationError("Report output must not be a symlink")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    try:
        descriptor = os.open(target, flags, 0o600)
    except FileExistsError as exc:
        raise OfflineVerificationError(
            "Refusing to overwrite an existing offline report"
        ) from exc
    except OSError as exc:
        raise OfflineVerificationError(
            "Unable to create offline report safely"
        ) from exc

    try:
        with os.fdopen(descriptor, "wb") as stream:
            view = memoryview(payload)
            while view:
                written = stream.write(view)
                if written is None or written <= 0:
                    raise OSError("Incomplete offline report write")
                view = view[written:]
            stream.flush()
            os.fsync(stream.fileno())
    except Exception as exc:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        if isinstance(exc, OfflineVerificationError):
            raise
        raise OfflineVerificationError("Unable to persist offline report") from exc

    return target


def verify_offline_collection(
    collection: str | os.PathLike[str],
    *,
    report_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Verify a V3 collection locally and optionally persist a portable report.

    This operation reads the supplied collection and uses the local verification
    implementation. It does not acquire evidence, contact remote services, or
    modify the collection. A matching digest establishes consistency with the
    supplied manifests, not independent authenticity or provenance.
    """
    verification = verify_v3_collection(collection)

    report: dict[str, Any] = {
        "format": OFFLINE_REPORT_FORMAT,
        "verification_mode": "offline",
        "network_accessed": False,
        "collection": str(Path(collection).expanduser().absolute()),
        "overall_status": verification.get("summary", {}).get(
            "overall_status", "ERROR"
        ),
        "verification": verification,
    }

    if report_path is not None:
        saved_path = write_offline_report(report, report_path)
        report["report_path"] = str(saved_path.absolute())

    return report
