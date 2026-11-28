"""Safe append-only storage and validation for V3 custody ledgers."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from kasevra.custody.events_v3 import (
    EVENT_FORMAT_V3,
    GENESIS_HASH_V3,
    CustodyEventV3,
    create_event_v3,
)
from kasevra.integrity.canonical import canonical_json_bytes, canonical_sha256

MAX_CUSTODY_LOG_BYTES = 64 * 1024 * 1024


class CustodyLogV3Error(Exception):
    """Raised when a V3 custody ledger cannot safely be read or appended."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CustodyLogV3Error(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _read_events(path: Path) -> list[dict[str, Any]]:
    if path.is_symlink():
        raise CustodyLogV3Error("V3 custody log must not be a symlink")
    if not path.exists():
        return []
    if not stat.S_ISREG(path.lstat().st_mode):
        raise CustodyLogV3Error("V3 custody log must be a regular file")
    if path.stat().st_size > MAX_CUSTODY_LOG_BYTES:
        raise CustodyLogV3Error("V3 custody log exceeds the size limit")

    events: list[dict[str, Any]] = []
    total = 0
    try:
        with path.open("rb") as stream:
            for line_number, line in enumerate(stream, 1):
                total += len(line)
                if total > MAX_CUSTODY_LOG_BYTES:
                    raise CustodyLogV3Error("V3 custody log exceeds the size limit")
                if not line.endswith(b"\n"):
                    raise CustodyLogV3Error(
                        f"Incomplete V3 custody log line {line_number}"
                    )
                try:
                    event = json.loads(
                        line.decode("utf-8"),
                        object_pairs_hook=_unique_object,
                        parse_constant=lambda item: (_ for _ in ()).throw(
                            CustodyLogV3Error(f"Invalid JSON constant: {item}")
                        ),
                    )
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise CustodyLogV3Error(
                        f"Invalid JSON at V3 custody log line {line_number}"
                    ) from exc
                if not isinstance(event, dict):
                    raise CustodyLogV3Error(
                        f"Invalid event at V3 custody log line {line_number}"
                    )
                events.append(event)
    except OSError as exc:
        raise CustodyLogV3Error("Unable to read V3 custody log") from exc
    return events


def validate_chain_v3(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Validate V3 event structure, sequence, manifest binding and hash continuity."""
    try:
        events = _read_events(Path(path))
        previous_hash = GENESIS_HASH_V3
        seen_ids: set[str] = set()
        expected_keys = {
            "format",
            "sequence",
            "event_id",
            "case_id",
            "evidence_id",
            "manifest_digest",
            "timestamp_utc",
            "operator",
            "action",
            "details",
            "previous_event_hash",
            "event_hash",
        }
        first_case: str | None = None
        first_manifest: str | None = None

        for index, event in enumerate(events, 1):
            if set(event) != expected_keys:
                raise CustodyLogV3Error(f"Invalid event structure at line {index}")
            if event["format"] != EVENT_FORMAT_V3:
                raise CustodyLogV3Error(f"Unsupported event format at line {index}")
            if event["sequence"] != index or isinstance(event["sequence"], bool):
                raise CustodyLogV3Error(f"Invalid event sequence at line {index}")
            event_id = event["event_id"]
            if not isinstance(event_id, str) or not event_id.strip():
                raise CustodyLogV3Error(f"Invalid event ID at line {index}")
            if event_id in seen_ids:
                raise CustodyLogV3Error(f"Duplicate event ID at line {index}")
            seen_ids.add(event_id)

            if index == 1:
                first_case = event["case_id"]
                first_manifest = event["manifest_digest"]
            elif event["case_id"] != first_case:
                raise CustodyLogV3Error(f"Case ID changed at line {index}")
            elif event["manifest_digest"] != first_manifest:
                raise CustodyLogV3Error(f"Manifest binding changed at line {index}")

            if event["previous_event_hash"] != previous_hash:
                raise CustodyLogV3Error(f"Broken hash chain at line {index}")

            payload = {
                key: value for key, value in event.items() if key != "event_hash"
            }
            try:
                canonical_json_bytes(payload)
                calculated = canonical_sha256(payload)
            except (TypeError, ValueError) as exc:
                raise CustodyLogV3Error(
                    f"Invalid canonical event data at line {index}"
                ) from exc
            if event["event_hash"] != calculated:
                raise CustodyLogV3Error(f"Event hash mismatch at line {index}")
            previous_hash = calculated

        return {
            "status": "PASS",
            "event_count": len(events),
            "chain_head": previous_hash,
            "case_id": first_case,
            "manifest_digest": first_manifest,
            "errors": [],
        }
    except (CustodyLogV3Error, TypeError, ValueError, OSError) as exc:
        return {
            "status": "ERROR",
            "event_count": 0,
            "chain_head": None,
            "case_id": None,
            "manifest_digest": None,
            "errors": [str(exc)],
        }


def append_event_v3(
    path: str | os.PathLike[str],
    *,
    case_id: str,
    manifest_digest: str,
    operator: str,
    action: str,
    details: dict[str, Any] | None = None,
    evidence_id: str | None = None,
) -> CustodyEventV3:
    """Append a manifest-bound event under an exclusive writer lock."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise CustodyLogV3Error("V3 custody log must not be a symlink")

    lock_path = target.with_name(target.name + ".lock")
    try:
        lock_fd = os.open(
            lock_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except FileExistsError as exc:
        raise CustodyLogV3Error("V3 custody writer lock already exists") from exc
    except OSError as exc:
        raise CustodyLogV3Error("Unable to create V3 custody writer lock") from exc

    try:
        with os.fdopen(lock_fd, "w", encoding="ascii") as lock_stream:
            lock_stream.write(f"{os.getpid()}\n")
            lock_stream.flush()
            os.fsync(lock_stream.fileno())

        if target.is_symlink():
            raise CustodyLogV3Error("V3 custody log must not be a symlink")

        validation = validate_chain_v3(target)
        if validation["status"] != "PASS":
            raise CustodyLogV3Error(
                "Refusing to append to invalid V3 custody log: "
                + "; ".join(validation["errors"])
            )

        if validation["event_count"]:
            if validation["case_id"] != case_id:
                raise CustodyLogV3Error("Case ID does not match the existing ledger")
            if validation["manifest_digest"] != manifest_digest:
                raise CustodyLogV3Error(
                    "Manifest digest does not match the existing ledger"
                )

        event = create_event_v3(
            sequence=validation["event_count"] + 1,
            case_id=case_id,
            manifest_digest=manifest_digest,
            operator=operator,
            action=action,
            details=details,
            evidence_id=evidence_id,
            previous_event_hash=validation["chain_head"],
        )

        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        descriptor = os.open(target, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise CustodyLogV3Error("V3 custody log must be a regular file")
            with os.fdopen(descriptor, "ab", closefd=False) as stream:
                stream.write(canonical_json_bytes(event.to_dict()) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(descriptor)
        return event
    except OSError as exc:
        raise CustodyLogV3Error("Unable to append V3 custody event safely") from exc
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass
