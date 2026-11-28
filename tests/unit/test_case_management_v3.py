"""Tests for offline V3 forensic case management."""

import json
import os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pytest

from kasevra.cases.case_management_v3 import (
    CaseManagementError,
    _append_event,
    add_case_note,
    change_case_status,
    create_case,
    get_case,
    link_evidence_manifest,
    verify_case_history,
)


def _append_parallel_case_event(arguments):
    directory, number = arguments
    return _append_event(
        Path(directory), "NOTE_ADDED", {"note": f"parallel-event-{number}"}
    )["sequence"]


def new_case(tmp_path, case_id="CASE-2026-001"):
    root = tmp_path / "cases"
    root.mkdir(exist_ok=True)
    return root, create_case(root, case_id, "Incident investigation", "Examiner A")


def test_create_and_read_case(tmp_path):
    root, case = new_case(tmp_path)
    assert case["case_id"] == "CASE-2026-001"
    assert case["current_status"] == "OPEN"
    assert len(case["events"]) == 1
    if os.name == "posix":
        assert (root / case["case_id"]).stat().st_mode & 0o777 == 0o700


def test_case_files_have_restricted_permissions(tmp_path):
    root, case = new_case(tmp_path)
    directory = root / case["case_id"]
    if os.name == "posix":
        assert (directory / "case.json").stat().st_mode & 0o777 == 0o600
        assert (directory / "events.jsonl").stat().st_mode & 0o777 == 0o600


def test_duplicate_case_creation_is_rejected(tmp_path):
    root, _ = new_case(tmp_path)
    with pytest.raises(FileExistsError):
        create_case(root, "CASE-2026-001", "Duplicate", "Examiner B")


@pytest.mark.parametrize("case_id", ["", "../escape", "a", "contains space", "x" * 65])
def test_rejects_invalid_case_identifier(tmp_path, case_id):
    root = tmp_path / "cases"
    root.mkdir()
    with pytest.raises(CaseManagementError, match="identifier"):
        create_case(root, case_id, "Title", "Examiner")


def test_status_lifecycle_is_append_only(tmp_path):
    root, case = new_case(tmp_path)
    updated = change_case_status(root, case["case_id"], "IN_PROGRESS")
    assert updated["current_status"] == "IN_PROGRESS"
    closed = change_case_status(root, case["case_id"], "CLOSED")
    assert closed["current_status"] == "CLOSED"
    assert [event["event_type"] for event in closed["events"]] == [
        "CASE_CREATED",
        "STATUS_CHANGED",
        "STATUS_CHANGED",
    ]


def test_rejects_invalid_status_transition(tmp_path):
    root, case = new_case(tmp_path)
    with pytest.raises(CaseManagementError, match="Invalid case status transition"):
        change_case_status(root, case["case_id"], "CLOSED")


def test_rejects_reopening_closed_case(tmp_path):
    root, case = new_case(tmp_path)
    change_case_status(root, case["case_id"], "IN_PROGRESS")
    change_case_status(root, case["case_id"], "CLOSED")
    with pytest.raises(CaseManagementError, match="Invalid case status transition"):
        change_case_status(root, case["case_id"], "OPEN")


def test_link_evidence_manifest(tmp_path):
    root, case = new_case(tmp_path)
    digest = "a" * 64
    updated = link_evidence_manifest(root, case["case_id"], digest)
    event = updated["events"][-1]
    assert event["event_type"] == "EVIDENCE_MANIFEST_LINKED"
    assert event["details"]["manifest_sha256"] == digest


def test_rejects_invalid_manifest_digest(tmp_path):
    root, case = new_case(tmp_path)
    with pytest.raises(CaseManagementError, match="SHA-256"):
        link_evidence_manifest(root, case["case_id"], "not-a-digest")


def test_add_case_note(tmp_path):
    root, case = new_case(tmp_path)
    updated = add_case_note(root, case["case_id"], "Evidence reviewed")
    assert updated["events"][-1]["details"]["note"] == "Evidence reviewed"


def test_rejects_notes_on_closed_case(tmp_path):
    root, case = new_case(tmp_path)
    change_case_status(root, case["case_id"], "IN_PROGRESS")
    change_case_status(root, case["case_id"], "CLOSED")
    with pytest.raises(CaseManagementError, match="closed case"):
        add_case_note(root, case["case_id"], "Late note")


def test_rejects_evidence_link_on_closed_case(tmp_path):
    root, case = new_case(tmp_path)
    change_case_status(root, case["case_id"], "IN_PROGRESS")
    change_case_status(root, case["case_id"], "CLOSED")
    with pytest.raises(CaseManagementError, match="closed case"):
        link_evidence_manifest(root, case["case_id"], "b" * 64)


def test_verifies_case_history(tmp_path):
    root, case = new_case(tmp_path)
    add_case_note(root, case["case_id"], "Initial review")
    result = verify_case_history(root, case["case_id"])
    assert result["status"] == "verified"
    assert result["event_count"] == 2
    assert result["network_accessed"] is False


def test_detects_event_tampering(tmp_path):
    root, case = new_case(tmp_path)
    ledger = root / case["case_id"] / "events.jsonl"
    event = json.loads(ledger.read_text().splitlines()[0])
    event["details"]["status"] = "CLOSED"
    ledger.write_text(json.dumps(event) + "\n")
    with pytest.raises(CaseManagementError, match="integrity verification failed"):
        get_case(root, case["case_id"])


def test_detects_event_removal(tmp_path):
    root, case = new_case(tmp_path)
    add_case_note(root, case["case_id"], "A note")
    ledger = root / case["case_id"] / "events.jsonl"
    ledger.write_text(ledger.read_text().splitlines()[0] + "\n")
    with pytest.raises(CaseManagementError, match="integrity verification failed"):
        verify_case_history(root, case["case_id"])


def test_rejects_case_directory_symlink(tmp_path):
    root = tmp_path / "cases"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "CASE-2026-001").symlink_to(outside, target_is_directory=True)
    with pytest.raises(CaseManagementError, match="symlink"):
        get_case(root, "CASE-2026-001")


def test_rejects_symlinked_case_root(tmp_path):
    actual = tmp_path / "actual"
    actual.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(actual, target_is_directory=True)
    with pytest.raises(CaseManagementError, match="non-symlink"):
        create_case(link, "CASE-2026-002", "Title", "Examiner")


def test_rejects_empty_case_note(tmp_path):
    root, case = new_case(tmp_path)
    with pytest.raises(CaseManagementError, match="case note"):
        add_case_note(root, case["case_id"], "   ")


def test_case_metadata_remains_unchanged(tmp_path):
    root, case = new_case(tmp_path)
    original = (root / case["case_id"] / "case.json").read_bytes()
    add_case_note(root, case["case_id"], "Append-only note")
    assert (root / case["case_id"] / "case.json").read_bytes() == original


def test_rejects_missing_case(tmp_path):
    root = tmp_path / "cases"
    root.mkdir()
    with pytest.raises(CaseManagementError, match="does not exist"):
        get_case(root, "CASE-2026-404")


def test_concurrent_process_appends_preserve_ledger_and_checkpoint(tmp_path):
    root, case = new_case(tmp_path)
    directory = root / case["case_id"]
    numbers = list(range(24))

    with ProcessPoolExecutor(max_workers=4) as executor:
        sequences = list(
            executor.map(
                _append_parallel_case_event,
                [(str(directory), number) for number in numbers],
            )
        )

    assert sorted(sequences) == list(range(2, 26))
    result = verify_case_history(root, case["case_id"])
    assert result["status"] == "verified"
    assert result["event_count"] == 25

    events = get_case(root, case["case_id"])["events"]
    notes = {
        event["details"]["note"]
        for event in events
        if event["event_type"] == "NOTE_ADDED"
    }
    assert notes == {f"parallel-event-{number}" for number in numbers}
    lock_file = directory / "events.lock"
    assert lock_file.is_file()
    assert not lock_file.is_symlink()
