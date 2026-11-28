"""Tests for deterministic KASEVRA V3 forensic timeline reconstruction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kasevra.collectors.acquisition import acquire_files
from kasevra.custody.chain_v3 import append_event_v3
from kasevra.integrity.manifest_v3 import build_manifest_v3, load_manifest_v3
from kasevra.integrity.timeline_v3 import (
    TimelineV3Error,
    build_timeline_v3,
)
from kasevra.schemas.manifest_v2 import (
    CaseRecord,
    EvidenceRecord,
    create_manifest,
)


def make_v3_manifest(tmp_path: Path, *, evidence=None):
    case = CaseRecord(
        "case-timeline",
        "Timeline test",
        "2026-11-28T10:00:00Z",
        "examiner",
    )
    parent = create_manifest(
        case=case,
        evidence=[] if evidence is None else evidence,
        status="complete",
    ).to_dict()
    value = build_manifest_v3(parent)
    path = tmp_path / "manifest-v3.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return value, path


def make_evidence(
    evidence_id="evidence-1",
    *,
    timestamp="2026-11-28T10:01:00Z",
    status="collected",
):
    return EvidenceRecord(
        evidence_id=evidence_id,
        file_name=f"{evidence_id}.txt",
        relative_path=f"{evidence_id}.txt",
        size_bytes=1,
        sha256="a" * 64 if status == "collected" else None,
        acquired_utc=timestamp,
        operator="examiner",
        source_description="test source",
        tool_name="KASEVRA",
        tool_version="3.0.0",
        status=status,
    )


def test_timeline_includes_case_and_evidence_events_in_time_order(tmp_path):
    value, _ = make_v3_manifest(
        tmp_path,
        evidence=[
            make_evidence("later", timestamp="2026-11-28T10:03:00Z"),
            make_evidence("earlier", timestamp="2026-11-28T10:01:00Z"),
        ],
    )

    report = build_timeline_v3(value)

    assert report["format"] == "kasevra-forensic-timeline-v3"
    assert report["event_count"] == 3
    assert [item["event_id"] for item in report["events"]] == [
        "case:case-timeline",
        "evidence:earlier",
        "evidence:later",
    ]


def test_equal_timestamps_have_deterministic_source_and_id_tie_breakers(tmp_path):
    value, _ = make_v3_manifest(
        tmp_path,
        evidence=[
            make_evidence("z"),
            make_evidence("a"),
        ],
    )

    first = build_timeline_v3(value)
    second = build_timeline_v3(value)

    assert first == second
    assert [item["event_id"] for item in first["events"]] == [
        "case:case-timeline",
        "evidence:a",
        "evidence:z",
    ]


def test_timeline_preserves_non_collected_acquisition_status(tmp_path):
    value, _ = make_v3_manifest(
        tmp_path,
        evidence=[make_evidence("skipped-item", status="skipped")],
    )

    report = build_timeline_v3(value)
    acquisition = report["events"][1]

    assert acquisition["action"] == "acquisition_skipped"
    assert acquisition["details"]["status"] == "skipped"


@pytest.mark.parametrize(
    "timestamp",
    [
        "not-a-date",
        "2026-11-28T10:00:00",
        "2026-11-28T10:00:00+01:00",
        "",
        None,
    ],
)
def test_timeline_rejects_invalid_or_non_utc_timestamps(tmp_path, timestamp):
    value, _ = make_v3_manifest(tmp_path)
    value["v2_manifest"]["case"]["created_utc"] = timestamp

    from kasevra.integrity.canonical import manifest_sha256

    value["v2_manifest"]["manifest_digest"] = manifest_sha256(value["v2_manifest"])
    value["v2_manifest_digest"] = value["v2_manifest"]["manifest_digest"]
    value["manifest_digest"] = manifest_sha256(
        {key: item for key, item in value.items() if key != "manifest_digest"}
    )

    with pytest.raises(TimelineV3Error):
        build_timeline_v3(value)


def test_timeline_rejects_duplicate_evidence_ids(tmp_path):
    value, _ = make_v3_manifest(
        tmp_path,
        evidence=[make_evidence("duplicate"), make_evidence("other")],
    )
    value["v2_manifest"]["evidence"][1]["evidence_id"] = "duplicate"

    from kasevra.integrity.canonical import manifest_sha256

    value["v2_manifest"]["manifest_digest"] = manifest_sha256(
        {
            key: item
            for key, item in value["v2_manifest"].items()
            if key != "manifest_digest"
        }
    )
    value["v2_manifest_digest"] = value["v2_manifest"]["manifest_digest"]
    value["manifest_digest"] = manifest_sha256(
        {key: item for key, item in value.items() if key != "manifest_digest"}
    )

    with pytest.raises(TimelineV3Error, match="Duplicate evidence ID"):
        build_timeline_v3(value)


def test_timeline_includes_only_valid_manifest_bound_custody_events(tmp_path):
    value, _ = make_v3_manifest(
        tmp_path,
        evidence=[make_evidence("evidence-1")],
    )
    ledger = tmp_path / "custody-v3.jsonl"
    append_event_v3(
        ledger,
        case_id="case-timeline",
        manifest_digest=value["manifest_digest"],
        operator="examiner",
        action="reviewed",
        evidence_id="evidence-1",
    )

    report = build_timeline_v3(value, ledger)

    assert report["custody_validation"] == "PASS"
    custody = [item for item in report["events"] if item["event_type"] == "custody"]
    assert len(custody) == 1
    assert custody[0]["action"] == "reviewed"
    assert custody[0]["evidence_id"] == "evidence-1"


def test_timeline_rejects_custody_case_or_manifest_mismatch(tmp_path):
    value, _ = make_v3_manifest(tmp_path)
    ledger = tmp_path / "custody-v3.jsonl"
    append_event_v3(
        ledger,
        case_id="different-case",
        manifest_digest=value["manifest_digest"],
        operator="examiner",
        action="reviewed",
    )

    with pytest.raises(TimelineV3Error, match="case ID"):
        build_timeline_v3(value, ledger)


def test_timeline_rejects_tampered_custody_ledger(tmp_path):
    value, _ = make_v3_manifest(tmp_path)
    ledger = tmp_path / "custody-v3.jsonl"
    append_event_v3(
        ledger,
        case_id="case-timeline",
        manifest_digest=value["manifest_digest"],
        operator="examiner",
        action="reviewed",
    )
    event = json.loads(ledger.read_text(encoding="utf-8"))
    event["action"] = "tampered"
    ledger.write_text(json.dumps(event) + "\n", encoding="utf-8")

    with pytest.raises(TimelineV3Error, match="chain validation failed"):
        build_timeline_v3(value, ledger)


def test_timeline_rejects_custody_reference_to_unknown_evidence(tmp_path):
    value, _ = make_v3_manifest(tmp_path)
    ledger = tmp_path / "custody-v3.jsonl"
    append_event_v3(
        ledger,
        case_id="case-timeline",
        manifest_digest=value["manifest_digest"],
        operator="examiner",
        action="reviewed",
        evidence_id="not-in-manifest",
    )

    with pytest.raises(TimelineV3Error, match="unknown evidence ID"):
        build_timeline_v3(value, ledger)


def test_timeline_can_load_manifest_from_path_and_excludes_filesystem_times(
    tmp_path,
):
    source = tmp_path / "source"
    source.mkdir()
    (source / "sample.txt").write_text("evidence", encoding="utf-8")
    collection = tmp_path / "collection"
    acquire_files(source, collection)
    manifest_path = collection / "manifest-v3.json"

    report = build_timeline_v3(manifest_path)
    serialized = json.dumps(report).lower()

    assert report["event_count"] == 2
    assert "st_mtime" not in serialized
    assert "st_ctime" not in serialized
    assert "filesystem creation, modification, and access timestamps" in (
        report["limitations"][-2].lower()
    )
    assert (
        load_manifest_v3(manifest_path)["manifest_digest"] == report["manifest_digest"]
    )


def test_timeline_output_is_deterministic_for_identical_inputs(tmp_path):
    value, _ = make_v3_manifest(
        tmp_path,
        evidence=[make_evidence("evidence-1")],
    )

    assert build_timeline_v3(value) == build_timeline_v3(value)
