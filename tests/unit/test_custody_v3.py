import json

import pytest

from kasevra.custody.chain_v3 import (
    CustodyLogV3Error,
    append_event_v3,
    validate_chain_v3,
)
from kasevra.custody.events_v3 import (
    CustodyEventV3Error,
    create_event_v3,
)

MANIFEST_DIGEST = "a" * 64


def append(log, action="acquired", **kwargs):
    return append_event_v3(
        log,
        case_id="case-v3",
        manifest_digest=MANIFEST_DIGEST,
        operator="examiner",
        action=action,
        **kwargs,
    )


def test_create_v3_event_is_manifest_bound():
    event = create_event_v3(
        sequence=1,
        case_id="case-v3",
        manifest_digest=MANIFEST_DIGEST,
        operator="examiner",
        action="acquired",
    )
    assert event.sequence == 1
    assert event.manifest_digest == MANIFEST_DIGEST
    assert event.previous_event_hash == "0" * 64
    assert len(event.event_hash) == 64


def test_rejects_invalid_sequence_and_manifest_digest():
    with pytest.raises(CustodyEventV3Error):
        create_event_v3(
            sequence=0,
            case_id="case-v3",
            manifest_digest=MANIFEST_DIGEST,
            operator="examiner",
            action="acquired",
        )
    with pytest.raises(CustodyEventV3Error):
        create_event_v3(
            sequence=1,
            case_id="case-v3",
            manifest_digest="invalid",
            operator="examiner",
            action="acquired",
        )


def test_append_and_validate_multiple_manifest_bound_events(tmp_path):
    log = tmp_path / "custody-v3.jsonl"
    first = append(log, evidence_id="evidence-1")
    second = append(log, action="verified", evidence_id="evidence-1")
    result = validate_chain_v3(log)
    assert first.sequence == 1
    assert second.sequence == 2
    assert second.previous_event_hash == first.event_hash
    assert result["status"] == "PASS"
    assert result["event_count"] == 2
    assert result["manifest_digest"] == MANIFEST_DIGEST


def test_rejects_case_or_manifest_change(tmp_path):
    log = tmp_path / "custody-v3.jsonl"
    append(log)
    with pytest.raises(CustodyLogV3Error):
        append_event_v3(
            log,
            case_id="different-case",
            manifest_digest=MANIFEST_DIGEST,
            operator="examiner",
            action="verified",
        )
    with pytest.raises(CustodyLogV3Error):
        append_event_v3(
            log,
            case_id="case-v3",
            manifest_digest="b" * 64,
            operator="examiner",
            action="verified",
        )


def test_detects_modified_event(tmp_path):
    log = tmp_path / "custody-v3.jsonl"
    append(log)
    record = json.loads(log.read_text().splitlines()[0])
    record["action"] = "tampered"
    log.write_text(json.dumps(record) + "\n")
    assert validate_chain_v3(log)["status"] == "ERROR"


def test_detects_reordered_or_deleted_events(tmp_path):
    log = tmp_path / "custody-v3.jsonl"
    append(log, "first")
    append(log, "second")
    records = log.read_text().splitlines()
    log.write_text(records[1] + "\n")
    assert validate_chain_v3(log)["status"] == "ERROR"


def test_rejects_incomplete_line_and_duplicate_json_keys(tmp_path):
    log = tmp_path / "custody-v3.jsonl"
    append(log)
    log.write_bytes(log.read_bytes().rstrip(b"\n"))
    assert validate_chain_v3(log)["status"] == "ERROR"
    log.write_text('{"format":"x","format":"y"}\n')
    assert validate_chain_v3(log)["status"] == "ERROR"


def test_refuses_symlink_and_existing_writer_lock(tmp_path):
    outside = tmp_path / "outside.jsonl"
    outside.write_text("")
    symlink = tmp_path / "symlink.jsonl"
    symlink.symlink_to(outside)
    with pytest.raises(CustodyLogV3Error):
        append(symlink)

    log = tmp_path / "locked.jsonl"
    lock = tmp_path / "locked.jsonl.lock"
    lock.write_text("active")
    with pytest.raises(CustodyLogV3Error):
        append(log)
    assert not log.exists()


def test_rejects_non_json_details():
    with pytest.raises(CustodyEventV3Error):
        create_event_v3(
            sequence=1,
            case_id="case-v3",
            manifest_digest=MANIFEST_DIGEST,
            operator="examiner",
            action="invalid",
            details={"unsafe": object()},
        )


def test_writer_lock_is_removed_after_append(tmp_path):
    log = tmp_path / "custody-v3.jsonl"
    append(log)
    assert not (tmp_path / "custody-v3.jsonl.lock").exists()
    assert validate_chain_v3(log)["status"] == "PASS"
