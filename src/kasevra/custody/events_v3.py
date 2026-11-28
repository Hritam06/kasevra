"""Versioned, manifest-bound chain-of-custody events."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from kasevra.core.identifiers import new_id
from kasevra.core.timestamps import format_utc
from kasevra.integrity.canonical import canonical_json_bytes, canonical_sha256

EVENT_FORMAT_V3 = "kasevra-custody-event-v3"
GENESIS_HASH_V3 = "0" * 64
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class CustodyEventV3Error(ValueError):
    """Raised when a V3 custody event is invalid."""


@dataclass(frozen=True)
class CustodyEventV3:
    sequence: int
    event_id: str
    case_id: str
    evidence_id: str | None
    manifest_digest: str
    timestamp_utc: str
    operator: str
    action: str
    details: dict[str, Any]
    previous_event_hash: str
    event_hash: str

    def payload(self) -> dict[str, Any]:
        return {
            "format": EVENT_FORMAT_V3,
            "sequence": self.sequence,
            "event_id": self.event_id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "manifest_digest": self.manifest_digest,
            "timestamp_utc": self.timestamp_utc,
            "operator": self.operator,
            "action": self.action,
            "details": self.details,
            "previous_event_hash": self.previous_event_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.payload(), "event_hash": self.event_hash}


def create_event_v3(
    *,
    sequence: int,
    case_id: str,
    manifest_digest: str,
    operator: str,
    action: str,
    details: dict[str, Any] | None = None,
    evidence_id: str | None = None,
    previous_event_hash: str = GENESIS_HASH_V3,
) -> CustodyEventV3:
    """Create a validated V3 event bound to a V3 manifest digest."""
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise CustodyEventV3Error("sequence must be a positive integer")

    for name, value in (
        ("case_id", case_id),
        ("operator", operator),
        ("action", action),
    ):
        if not isinstance(value, str) or not value.strip():
            raise CustodyEventV3Error(f"{name} cannot be empty")

    if not isinstance(manifest_digest, str) or not _SHA256.fullmatch(manifest_digest):
        raise CustodyEventV3Error(
            "manifest_digest must be a SHA-256 hexadecimal digest"
        )

    if not isinstance(previous_event_hash, str) or not _SHA256.fullmatch(
        previous_event_hash
    ):
        raise CustodyEventV3Error(
            "previous_event_hash must be a SHA-256 hexadecimal digest"
        )

    if evidence_id is not None and (
        not isinstance(evidence_id, str) or not evidence_id.strip()
    ):
        raise CustodyEventV3Error("evidence_id must be a non-empty string or None")

    event_details = {} if details is None else details
    if not isinstance(event_details, dict):
        raise CustodyEventV3Error("details must be a dictionary")

    try:
        canonical_json_bytes(event_details)
    except (TypeError, ValueError) as exc:
        raise CustodyEventV3Error(
            "details must contain canonical JSON-compatible values"
        ) from exc

    payload = {
        "format": EVENT_FORMAT_V3,
        "sequence": sequence,
        "event_id": new_id("event"),
        "case_id": case_id,
        "evidence_id": evidence_id,
        "manifest_digest": manifest_digest,
        "timestamp_utc": format_utc(),
        "operator": operator,
        "action": action,
        "details": event_details,
        "previous_event_hash": previous_event_hash,
    }
    digest = canonical_sha256(payload)

    return CustodyEventV3(
        sequence=sequence,
        event_id=payload["event_id"],
        case_id=case_id,
        evidence_id=evidence_id,
        manifest_digest=manifest_digest,
        timestamp_utc=payload["timestamp_utc"],
        operator=operator,
        action=action,
        details=event_details,
        previous_event_hash=previous_event_hash,
        event_hash=digest,
    )
