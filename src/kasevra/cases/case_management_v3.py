"""Offline V3 forensic case management with an append-only hash-chained ledger."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FORMAT = "kasevra-forensic-case-v3"
EVENT_FORMAT = "kasevra-case-event-v1"
ZERO_HASH = "0" * 64
MAX_CASE_FILE_SIZE = 4 * 1024 * 1024
MAX_EVENT_LOG_SIZE = 64 * 1024 * 1024
MAX_NOTE_LENGTH = 16_384
CASE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
VALID_STATUSES = {"OPEN", "IN_PROGRESS", "CLOSED"}
TRANSITIONS = {
    "OPEN": {"IN_PROGRESS"},
    "IN_PROGRESS": {"CLOSED"},
    "CLOSED": set(),
}


class CaseManagementError(ValueError):
    """Raised when case data or a case operation is invalid."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _validate_case_id(case_id: str) -> str:
    if not isinstance(case_id, str) or not CASE_ID_PATTERN.fullmatch(case_id):
        raise CaseManagementError("Invalid case identifier")
    return case_id


def _validate_text(value: str, field: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise CaseManagementError(f"Invalid {field}")
    if "\x00" in value:
        raise CaseManagementError(f"Invalid {field}")
    return value.strip()


def _case_directory(root: str | os.PathLike[str], case_id: str) -> Path:
    _validate_case_id(case_id)
    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise CaseManagementError("Case root must be an existing non-symlink directory")
    resolved = base.resolve(strict=True)
    directory = resolved / case_id
    if directory.parent != resolved:
        raise CaseManagementError("Invalid case directory")
    if directory.is_symlink():
        raise CaseManagementError("Case directory cannot be a symlink")
    return directory


def _read_regular(path: Path, maximum: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise CaseManagementError(f"Unsafe or oversized case file: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise CaseManagementError(f"Case file exceeds size limit: {path.name}")
    return data


def _write_new(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _event_hash(event: dict[str, Any]) -> str:
    payload = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _make_event(
    *,
    sequence: int,
    previous_hash: str,
    event_type: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    event = {
        "format": EVENT_FORMAT,
        "sequence": sequence,
        "timestamp": _timestamp(),
        "event_type": event_type,
        "details": details,
        "previous_hash": previous_hash,
    }
    event["event_hash"] = _event_hash(event)
    return event


def _read_case_record(directory: Path) -> dict[str, Any]:
    path = directory / "case.json"
    try:
        record = json.loads(_read_regular(path, MAX_CASE_FILE_SIZE))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaseManagementError("Unable to read case record") from exc
    if (
        not isinstance(record, dict)
        or record.get("format") != FORMAT
        or record.get("case_id") != directory.name
        or record.get("initial_status") != "OPEN"
    ):
        raise CaseManagementError("Invalid case record")
    return record


def _read_events(directory: Path) -> list[dict[str, Any]]:
    path = directory / "events.jsonl"
    try:
        raw = _read_regular(path, MAX_EVENT_LOG_SIZE)
    except OSError as exc:
        raise CaseManagementError("Unable to read case event ledger") from exc
    if not raw:
        raise CaseManagementError("Case event ledger is empty")
    events: list[dict[str, Any]] = []
    previous_hash = ZERO_HASH
    for line_number, line in enumerate(raw.splitlines(), start=1):
        try:
            event = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CaseManagementError(
                f"Invalid event ledger line: {line_number}"
            ) from exc
        if not isinstance(event, dict):
            raise CaseManagementError("Invalid case event")
        if (
            event.get("format") != EVENT_FORMAT
            or event.get("sequence") != line_number
            or event.get("previous_hash") != previous_hash
            or event.get("event_hash") != _event_hash(event)
            or not isinstance(event.get("details"), dict)
            or not isinstance(event.get("event_type"), str)
            or not isinstance(event.get("timestamp"), str)
        ):
            raise CaseManagementError(
                f"Case event integrity verification failed at sequence {line_number}"
            )
        previous_hash = event["event_hash"]
        events.append(event)

    checkpoint_path = directory / "events.head"
    try:
        checkpoint = json.loads(_read_regular(checkpoint_path, 4096))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaseManagementError("Unable to read case ledger checkpoint") from exc

    if (
        not isinstance(checkpoint, dict)
        or checkpoint.get("format") != "kasevra-case-ledger-checkpoint-v1"
        or not isinstance(checkpoint.get("event_count"), int)
        or isinstance(checkpoint.get("event_count"), bool)
        or checkpoint["event_count"] != len(events)
        or checkpoint.get("final_event_hash") != previous_hash
    ):
        raise CaseManagementError(
            "Case event integrity verification failed: ledger checkpoint mismatch"
        )

    return events


def _update_case_checkpoint(
    directory: Path, event_count: int, final_event_hash: str
) -> None:
    """Atomically update the independently checked ledger checkpoint."""
    checkpoint = {
        "format": "kasevra-case-ledger-checkpoint-v1",
        "event_count": event_count,
        "final_event_hash": final_event_hash,
    }
    target = directory / "events.head"
    temporary = directory / f".events.head.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_canonical(checkpoint))
            stream.flush()
            os.fsync(stream.fileno())

        if not stat.S_ISREG(target.lstat().st_mode):
            raise CaseManagementError("Unsafe case ledger checkpoint")

        os.replace(temporary, target)
        if os.name == "posix":
            directory_fd = os.open(
                directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


@contextmanager
def _case_ledger_lock(directory: Path):
    """Serialize case-ledger mutations using OS-managed process locks."""
    lock_path = directory / "events.lock"
    flags = os.O_RDWR | os.O_CREAT
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise CaseManagementError("Unable to open case ledger lock") from exc

    locked = False
    try:
        opened = os.fstat(fd)
        linked = lock_path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(linked.st_mode)
            or (opened.st_dev, opened.st_ino) != (linked.st_dev, linked.st_ino)
        ):
            raise CaseManagementError("Unsafe case ledger lock file")

        if os.name == "nt":
            import msvcrt

            # Windows byte-range locks require the locked byte to exist.
            if opened.st_size == 0:
                os.write(fd, b"\0")
                os.fsync(fd)
            while True:
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError as exc:
                    if exc.errno not in {
                        errno.EACCES,
                        errno.EAGAIN,
                        errno.EDEADLK,
                        getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
                    }:
                        raise
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True

        yield
    finally:
        if locked:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _append_event(
    directory: Path, event_type: str, details: dict[str, Any]
) -> dict[str, Any]:
    ledger = directory / "events.jsonl"

    with _case_ledger_lock(directory):
        flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_BINARY", 0)
        fd = os.open(ledger, flags)
        try:
            with os.fdopen(fd, "r+b") as stream:
                stream.seek(0, os.SEEK_END)
                current_size = stream.tell()
                if current_size > MAX_EVENT_LOG_SIZE:
                    raise CaseManagementError("Case event ledger exceeds size limit")

                events = [] if current_size == 0 else _read_events(directory)
                event = _make_event(
                    sequence=len(events) + 1,
                    previous_hash=events[-1]["event_hash"] if events else ZERO_HASH,
                    event_type=event_type,
                    details=details,
                )
                encoded = _canonical(event) + b"\n"
                if current_size + len(encoded) > MAX_EVENT_LOG_SIZE:
                    raise CaseManagementError("Case event ledger exceeds size limit")

                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
                _update_case_checkpoint(
                    directory, len(events) + 1, event["event_hash"]
                )
                return event
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


def create_case(
    root: str | os.PathLike[str],
    case_id: str,
    title: str,
    examiner: str,
    description: str = "",
) -> dict[str, Any]:
    """Create a new case with protected metadata and its initial ledger event."""
    _validate_case_id(case_id)
    title = _validate_text(title, "case title", 256)
    examiner = _validate_text(examiner, "examiner", 256)
    if not isinstance(description, str) or len(description) > 16_384:
        raise CaseManagementError("Invalid case description")
    if "\x00" in description:
        raise CaseManagementError("Invalid case description")

    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise CaseManagementError("Case root must be an existing non-symlink directory")
    directory = base.resolve(strict=True) / case_id
    directory.mkdir(mode=0o700 if os.name == "posix" else 0o777)

    record = {
        "format": FORMAT,
        "schema_version": "3.0.0",
        "case_id": case_id,
        "title": title,
        "examiner": examiner,
        "description": description,
        "created_at": _timestamp(),
        "initial_status": "OPEN",
    }
    try:
        _write_new(directory / "case.json", _canonical(record))
        _write_new(directory / "events.jsonl", b"")
        _write_new(
            directory / "events.head",
            _canonical(
                {
                    "format": "kasevra-case-ledger-checkpoint-v1",
                    "event_count": 0,
                    "final_event_hash": ZERO_HASH,
                }
            ),
        )
        _append_event(directory, "CASE_CREATED", {"status": "OPEN"})
    except BaseException:
        for name in ("case.json", "events.jsonl", "events.head", "events.lock"):
            try:
                (directory / name).unlink()
            except OSError:
                pass
        try:
            directory.rmdir()
        except OSError:
            pass
        raise
    return get_case(base, case_id)


def get_case(root: str | os.PathLike[str], case_id: str) -> dict[str, Any]:
    """Read case metadata, validate its entire ledger, and return current status."""
    directory = _case_directory(root, case_id)
    if not directory.is_dir():
        raise CaseManagementError("Case does not exist")
    record = _read_case_record(directory)
    events = _read_events(directory)
    if not events or events[0]["event_type"] != "CASE_CREATED":
        raise CaseManagementError("Case creation event is missing")
    status = record["initial_status"]
    for event in events[1:]:
        if event["event_type"] == "STATUS_CHANGED":
            new_status = event["details"].get("to")
            if new_status not in VALID_STATUSES:
                raise CaseManagementError("Invalid case status event")
            status = new_status
    return {**record, "current_status": status, "events": events}


def change_case_status(
    root: str | os.PathLike[str], case_id: str, new_status: str
) -> dict[str, Any]:
    """Append a valid case lifecycle transition to the case ledger."""
    if new_status not in VALID_STATUSES:
        raise CaseManagementError("Unsupported case status")
    current = get_case(root, case_id)
    old_status = current["current_status"]
    if new_status not in TRANSITIONS[old_status]:
        raise CaseManagementError(
            f"Invalid case status transition: {old_status} to {new_status}"
        )
    directory = _case_directory(root, case_id)
    _append_event(
        directory,
        "STATUS_CHANGED",
        {"from": old_status, "to": new_status},
    )
    return get_case(root, case_id)


def link_evidence_manifest(
    root: str | os.PathLike[str],
    case_id: str,
    manifest_sha256: str,
    manifest_format: str = "kasevra-evidence-manifest-v3",
) -> dict[str, Any]:
    """Record a validated SHA-256 evidence-manifest reference in the case ledger."""
    if (
        not isinstance(manifest_sha256, str)
        or len(manifest_sha256) != 64
        or any(char not in "0123456789abcdef" for char in manifest_sha256)
    ):
        raise CaseManagementError("Invalid evidence manifest SHA-256 digest")
    manifest_format = _validate_text(manifest_format, "manifest format", 128)
    case = get_case(root, case_id)
    if case["current_status"] == "CLOSED":
        raise CaseManagementError("Cannot link evidence to a closed case")
    directory = _case_directory(root, case_id)
    _append_event(
        directory,
        "EVIDENCE_MANIFEST_LINKED",
        {
            "manifest_sha256": manifest_sha256,
            "manifest_format": manifest_format,
        },
    )
    return get_case(root, case_id)


def add_case_note(
    root: str | os.PathLike[str], case_id: str, note: str
) -> dict[str, Any]:
    """Append a bounded case note without modifying the original case record."""
    note = _validate_text(note, "case note", MAX_NOTE_LENGTH)
    case = get_case(root, case_id)
    if case["current_status"] == "CLOSED":
        raise CaseManagementError("Cannot add a note to a closed case")
    directory = _case_directory(root, case_id)
    _append_event(directory, "NOTE_ADDED", {"note": note})
    return get_case(root, case_id)


def verify_case_history(root: str | os.PathLike[str], case_id: str) -> dict[str, Any]:
    """Independently validate case metadata and the complete hash-chained ledger."""
    case = get_case(root, case_id)
    events = case["events"]
    return {
        "status": "verified",
        "format": EVENT_FORMAT,
        "case_id": case_id,
        "event_count": len(events),
        "final_event_hash": events[-1]["event_hash"],
        "current_status": case["current_status"],
        "network_accessed": False,
    }
