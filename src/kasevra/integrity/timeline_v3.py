"""Deterministic forensic evidence timeline reconstruction for KASEVRA V3."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kasevra.custody.chain_v3 import validate_chain_v3
from kasevra.integrity.manifest_v3 import load_manifest_v3
from kasevra.schemas.manifest_v2 import ACQUISITION_STATUSES

TIMELINE_FORMAT_V3 = "kasevra-forensic-timeline-v3"


class TimelineV3Error(ValueError):
    """Raised when a V3 forensic timeline cannot be safely reconstructed."""


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TimelineV3Error(f"{field} must be a non-empty string")
    return value


def _utc_timestamp(value: Any, field: str) -> tuple[str, datetime]:
    """Validate the manifest's explicit UTC timestamp representation."""
    if not isinstance(value, str) or not value.endswith("Z"):
        raise TimelineV3Error(f"{field} must be an ISO 8601 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TimelineV3Error(f"{field} is not a valid UTC timestamp") from exc
    if parsed.utcoffset() != UTC.utcoffset(parsed):
        raise TimelineV3Error(f"{field} must represent UTC")
    normalized = parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return normalized, parsed.astimezone(UTC)


def _load_custody_events(
    path: str | Path,
    *,
    case_id: str,
    manifest_digest: str,
    evidence_ids: set[str],
) -> list[dict[str, Any]]:
    """Validate and load a manifest-bound V3 custody ledger."""
    target = Path(path)
    if target.is_symlink():
        raise TimelineV3Error("V3 custody log must not be a symbolic link")

    validation = validate_chain_v3(target)
    if validation["status"] != "PASS":
        raise TimelineV3Error(
            "V3 custody chain validation failed: "
            + "; ".join(validation.get("errors", []))
        )

    if validation["event_count"] == 0:
        return []

    if validation["case_id"] != case_id:
        raise TimelineV3Error("Custody ledger case ID does not match V3 manifest")
    if validation["manifest_digest"] != manifest_digest:
        raise TimelineV3Error("Custody ledger digest does not match V3 manifest")

    try:
        raw_lines = target.read_text(encoding="utf-8").splitlines()
        events = [json.loads(line) for line in raw_lines]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TimelineV3Error("Unable to read validated V3 custody events") from exc

    if len(events) != validation["event_count"]:
        raise TimelineV3Error("Custody ledger changed during timeline reconstruction")

    for index, event in enumerate(events, 1):
        if not isinstance(event, dict):
            raise TimelineV3Error(f"Invalid custody event at sequence {index}")
        timestamp, _ = _utc_timestamp(
            event.get("timestamp_utc"),
            f"custody event {index} timestamp_utc",
        )
        event["timestamp_utc"] = timestamp
        evidence_id = event.get("evidence_id")
        if evidence_id is not None and evidence_id not in evidence_ids:
            raise TimelineV3Error(
                f"Custody event {index} references unknown evidence ID"
            )

    return events


def build_timeline_v3(
    manifest: dict[str, Any] | str | Path,
    custody_log: str | Path | None = None,
) -> dict[str, Any]:
    """Build a deterministic timeline from a validated V3 manifest.

    The manifest may be supplied as an already-loaded object or as a path.
    Filesystem metadata timestamps are intentionally excluded. The timeline
    records timestamps declared by the manifest and custody ledger only.
    """
    from kasevra.schemas.manifest_v3 import validate_manifest_v3

    try:
        value = (
            load_manifest_v3(manifest)
            if isinstance(manifest, (str, Path))
            else validate_manifest_v3(manifest)
        )
    except Exception as exc:
        raise TimelineV3Error(f"Invalid V3 manifest: {exc}") from exc

    v2 = value["v2_manifest"]
    case = v2.get("case")
    evidence = v2.get("evidence")

    if not isinstance(case, dict):
        raise TimelineV3Error("V2 manifest case record must be an object")
    if not isinstance(evidence, list):
        raise TimelineV3Error("V2 manifest evidence records must be a list")

    case_id = _required_text(case.get("case_id"), "case.case_id")
    case_operator = _required_text(case.get("operator_id"), "case.operator_id")
    manifest_digest = _required_text(value.get("manifest_digest"), "manifest_digest")
    case_timestamp, case_dt = _utc_timestamp(
        case.get("created_utc"), "case.created_utc"
    )

    events: list[dict[str, Any]] = [
        {
            "event_id": f"case:{case_id}",
            "event_type": "case_created",
            "timestamp_utc": case_timestamp,
            "case_id": case_id,
            "manifest_digest": manifest_digest,
            "evidence_id": None,
            "operator": case_operator,
            "action": "case_created",
            "details": {
                "case_name": _required_text(case.get("case_name"), "case.case_name")
            },
            "source": "v2_manifest.case.created_utc",
            "_sort": (case_dt, 0, case_id),
        }
    ]

    evidence_ids: set[str] = set()
    for index, record in enumerate(evidence):
        if not isinstance(record, dict):
            raise TimelineV3Error(f"Evidence record {index} must be an object")

        evidence_id = _required_text(
            record.get("evidence_id"), f"evidence[{index}].evidence_id"
        )
        if evidence_id in evidence_ids:
            raise TimelineV3Error(f"Duplicate evidence ID: {evidence_id}")
        evidence_ids.add(evidence_id)

        status = record.get("status")
        if status not in ACQUISITION_STATUSES:
            raise TimelineV3Error(
                f"Unsupported acquisition status for evidence {evidence_id}"
            )

        timestamp, parsed = _utc_timestamp(
            record.get("acquired_utc"),
            f"evidence[{index}].acquired_utc",
        )
        operator = _required_text(record.get("operator"), f"evidence[{index}].operator")
        file_name = _required_text(
            record.get("file_name"), f"evidence[{index}].file_name"
        )
        relative_path = _required_text(
            record.get("relative_path"), f"evidence[{index}].relative_path"
        )

        events.append(
            {
                "event_id": f"evidence:{evidence_id}",
                "event_type": "evidence_acquisition",
                "timestamp_utc": timestamp,
                "case_id": case_id,
                "manifest_digest": manifest_digest,
                "evidence_id": evidence_id,
                "operator": operator,
                "action": f"acquisition_{status}",
                "details": {
                    "status": status,
                    "file_name": file_name,
                    "relative_path": relative_path,
                },
                "source": f"v2_manifest.evidence[{evidence_id}].acquired_utc",
                "_sort": (parsed, 1, evidence_id),
            }
        )

    custody_events: list[dict[str, Any]] = []
    if custody_log is not None:
        custody_events = _load_custody_events(
            custody_log,
            case_id=case_id,
            manifest_digest=manifest_digest,
            evidence_ids=evidence_ids,
        )

    for event in custody_events:
        timestamp, parsed = _utc_timestamp(
            event["timestamp_utc"],
            f"custody event {event['sequence']} timestamp_utc",
        )
        event_id = _required_text(
            event.get("event_id"), f"custody event {event['sequence']} event_id"
        )
        events.append(
            {
                "event_id": f"custody:{event_id}",
                "event_type": "custody",
                "timestamp_utc": timestamp,
                "case_id": case_id,
                "manifest_digest": manifest_digest,
                "evidence_id": event.get("evidence_id"),
                "operator": _required_text(
                    event.get("operator"), f"custody event {event_id} operator"
                ),
                "action": _required_text(
                    event.get("action"), f"custody event {event_id} action"
                ),
                "details": event.get("details", {}),
                "source": f"v3_custody_ledger.sequence[{event['sequence']}]",
                "_sort": (parsed, 2, f"{event['sequence']:020d}:{event_id}"),
            }
        )

    events.sort(key=lambda item: item["_sort"])
    for event in events:
        del event["_sort"]

    return {
        "format": TIMELINE_FORMAT_V3,
        "schema_version": "3.0.0",
        "case_id": case_id,
        "manifest_digest": manifest_digest,
        "event_count": len(events),
        "events": events,
        "custody_validation": ("PASS" if custody_log is not None else "NOT_PROVIDED"),
        "provenance": {
            "case_creation": "V2 manifest case.created_utc",
            "evidence_acquisition": "V2 manifest evidence.acquired_utc",
            "custody": (
                "V3 hash-chain-validated custody ledger timestamp_utc"
                if custody_log is not None
                else "No custody ledger supplied"
            ),
        },
        "limitations": [
            (
                "Timeline timestamps are declared by the supplied manifest "
                "or custody ledger; "
            ),
            "they are not independently authenticated.",
            "A valid manifest digest establishes content consistency, not the "
            "real-world time, operator identity, or provenance of an event.",
            "A valid custody hash chain establishes ledger integrity and sequence "
            "consistency, not the truth of recorded event claims.",
            "Filesystem creation, modification, and access timestamps are excluded "
            "from this event timeline because they are observational metadata and "
            "are not independently authenticated.",
            "Event ordering is chronological by declared UTC timestamp, with "
            "deterministic source and identifier tie-breakers.",
        ],
    }
