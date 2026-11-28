"""Versioned V3 forensic report construction and protected export."""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import stat
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPORT_FORMAT = "kasevra-forensic-report-v3"
SCHEMA_VERSION = "3.0.0"
MAX_REPORT_BYTES = 16 * 1024 * 1024
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SECTION_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class ForensicReportV3Error(Exception):
    """Raised when V3 forensic report construction or export fails."""


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ForensicReportV3Error(
            "Report contains unsupported or non-finite JSON data"
        ) from exc


def _validate_sections(sections: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(sections, Mapping):
        raise ForensicReportV3Error("Report sections must be a mapping")
    result: dict[str, Any] = {}
    for name, value in sections.items():
        if not isinstance(name, str) or not _SECTION_PATTERN.fullmatch(name):
            raise ForensicReportV3Error("Invalid report section name")
        result[name] = value
    return result


def _validate_timestamp(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ForensicReportV3Error("generated_at must be a non-empty ISO timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ForensicReportV3Error("generated_at must be an ISO timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ForensicReportV3Error("generated_at must include a timezone")
    return parsed.astimezone(UTC).isoformat()


def build_forensic_report(
    *,
    case_id: str,
    collection_manifest_digest: str,
    sections: Mapping[str, Any],
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a versioned report bound to a collection manifest digest.

    The report digest is an unkeyed SHA-256 integrity checksum, not a
    digital signature or proof of author identity.
    """
    if not isinstance(case_id, str) or not case_id.strip() or len(case_id) > 256:
        raise ForensicReportV3Error("case_id must contain 1 to 256 characters")
    if not isinstance(collection_manifest_digest, str) or not _DIGEST_PATTERN.fullmatch(
        collection_manifest_digest
    ):
        raise ForensicReportV3Error("Invalid collection manifest SHA-256 digest")

    timestamp = (
        _validate_timestamp(generated_at)
        if generated_at is not None
        else datetime.now(UTC).isoformat()
    )
    validated_sections = _validate_sections(sections)
    report: dict[str, Any] = {
        "format": REPORT_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "collection_manifest_digest": collection_manifest_digest,
        "generated_at": timestamp,
        "sections": validated_sections,
    }
    report["report_digest"] = hashlib.sha256(_canonical_bytes(report)).hexdigest()
    if len(_canonical_bytes(report)) > MAX_REPORT_BYTES:
        raise ForensicReportV3Error("Report exceeds maximum permitted size")
    return report


def verify_forensic_report(report: Mapping[str, Any]) -> bool:
    """Verify report structure and its canonical SHA-256 integrity digest."""
    if not isinstance(report, Mapping):
        return False
    try:
        supplied = dict(report)
        digest = supplied.pop("report_digest")
        if (
            supplied.get("format") != REPORT_FORMAT
            or supplied.get("schema_version") != SCHEMA_VERSION
            or not isinstance(supplied.get("case_id"), str)
            or not supplied["case_id"].strip()
            or not isinstance(supplied.get("collection_manifest_digest"), str)
            or not _DIGEST_PATTERN.fullmatch(supplied["collection_manifest_digest"])
            or not isinstance(supplied.get("sections"), dict)
        ):
            return False
        _validate_timestamp(supplied.get("generated_at"))
        _validate_sections(supplied["sections"])
        if not isinstance(digest, str) or not _DIGEST_PATTERN.fullmatch(digest):
            return False
        if (
            len(_canonical_bytes({**supplied, "report_digest": digest}))
            > MAX_REPORT_BYTES
        ):
            return False
        expected = hashlib.sha256(_canonical_bytes(supplied)).hexdigest()
        return digest == expected
    except (KeyError, ForensicReportV3Error, TypeError, ValueError):
        return False


def render_report_json(report: Mapping[str, Any], *, pretty: bool = True) -> str:
    """Serialize a verified report as portable UTF-8 JSON."""
    if not verify_forensic_report(report):
        raise ForensicReportV3Error("Cannot serialize an invalid or modified report")
    try:
        return json.dumps(
            dict(report),
            sort_keys=True,
            ensure_ascii=False,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ForensicReportV3Error("Report cannot be serialized") from exc


def render_report_html(report: Mapping[str, Any]) -> str:
    """Render a self-contained HTML report with escaped JSON content."""
    serialized = render_report_json(report, pretty=True)
    escaped = html.escape(serialized)
    title = html.escape(str(report["case_id"]))
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>Forensic Report: {title}</title>\n"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;"
        "line-height:1.5}pre{white-space:pre-wrap;overflow-wrap:anywhere;"
        "background:#f4f4f4;padding:1rem;border-radius:.5rem}</style>\n"
        "</head>\n<body>\n"
        f"<h1>Forensic Report: {title}</h1>\n"
        f"<pre>{escaped}</pre>\n"
        "</body>\n</html>\n"
    )


def save_report_json(
    report: Mapping[str, Any],
    destination: str | os.PathLike[str],
) -> Path:
    """Save a verified report without overwriting or following a symlink."""
    serialized = render_report_json(report, pretty=True).encode("utf-8")
    if len(serialized) > MAX_REPORT_BYTES:
        raise ForensicReportV3Error("Report exceeds maximum permitted size")

    path = Path(os.path.abspath(destination))
    parent = path.parent
    current = Path(parent.anchor)
    for component in parent.parts[1:]:
        current = current / component
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ForensicReportV3Error("Cannot inspect report destination") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ForensicReportV3Error(
                "Report destination parents must be non-symlink directories"
            )

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        raise
    except OSError as exc:
        raise ForensicReportV3Error("Cannot safely create report file") from exc

    try:
        view = memoryview(serialized)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("Short write while saving report")
            view = view[written:]
        os.fsync(descriptor)
    except OSError as exc:
        try:
            path.unlink()
        except OSError:
            pass
        raise ForensicReportV3Error("Failed to persist report safely") from exc
    finally:
        os.close(descriptor)

    if os.name == "posix":
        os.chmod(path, 0o600)
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise ForensicReportV3Error("Report file permissions are not restrictive")
    return path
