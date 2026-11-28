"""Tests for V3 versioned, digest-protected evidence manifests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kasevra.collectors.acquisition import acquire_files
from kasevra.core.identifiers import new_id
from kasevra.core.timestamps import format_utc
from kasevra.integrity.manifest_v3 import (
    build_manifest_v3,
    load_manifest_v3,
    write_manifest_v3,
)
from kasevra.integrity.verification import verify_v2_collection
from kasevra.schemas.manifest_v2 import CaseRecord, create_manifest
from kasevra.schemas.manifest_v3 import MAX_MANIFEST_BYTES, ManifestV3Error


def make_v2_manifest():
    case = CaseRecord(new_id("case"), "V3 test case", format_utc(), "tester")
    return create_manifest(case=case, evidence=[], status="complete").to_dict()


def test_v3_manifest_round_trip_and_parent_digest(tmp_path):
    path = tmp_path / "manifest-v3.json"
    original = make_v2_manifest()
    created = write_manifest_v3(path, original)
    loaded = load_manifest_v3(path)

    assert loaded == created
    assert loaded["v2_manifest"] == original
    assert loaded["v2_manifest_digest"] == original["manifest_digest"]
    assert loaded["signature"]["status"] == "unsigned"


def test_v3_manifest_refuses_overwrite(tmp_path):
    path = tmp_path / "manifest-v3.json"
    write_manifest_v3(path, make_v2_manifest())

    with pytest.raises(FileExistsError):
        write_manifest_v3(path, make_v2_manifest())


def test_v3_manifest_detects_tampering(tmp_path):
    path = tmp_path / "manifest-v3.json"
    write_manifest_v3(path, make_v2_manifest())

    data = json.loads(path.read_text(encoding="utf-8"))
    data["v2_manifest"]["case"]["case_name"] = "Tampered"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ManifestV3Error):
        load_manifest_v3(path)


def test_v3_manifest_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"format":"first","format":"second"}', encoding="utf-8")

    with pytest.raises(ManifestV3Error, match="Duplicate JSON object key"):
        load_manifest_v3(path)


def test_v3_manifest_rejects_oversized_file(tmp_path):
    path = tmp_path / "oversized.json"
    path.write_bytes(b"x" * (MAX_MANIFEST_BYTES + 1))

    with pytest.raises(ManifestV3Error, match="size limit"):
        load_manifest_v3(path)


def test_v3_manifest_rejects_invalid_v2_parent_digest():
    parent = make_v2_manifest()
    parent["case"]["case_name"] = "Tampered"

    with pytest.raises(ManifestV3Error, match="V2 manifest digest"):
        build_manifest_v3(parent)


def test_acquisition_writes_v3_and_v2_verification_still_passes(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "one.txt").write_text("evidence one", encoding="utf-8")
    (source / "two.txt").write_text("evidence two", encoding="utf-8")

    destination = tmp_path / "collection"
    result = acquire_files(source, destination)

    v3_path = destination / "manifest-v3.json"
    assert result["collection_status"] == "complete"
    assert result["collected_count"] == 2
    assert Path(result["manifest_v3_path"]) == v3_path
    assert v3_path.is_file()
    assert load_manifest_v3(v3_path)["manifest_digest"] == result["manifest_v3_digest"]

    report = verify_v2_collection(destination)
    assert report["manifest_integrity"] == "PASS"
    assert report["summary"]["overall_status"] == "PASS"
    assert report["summary"]["UNEXPECTED"] == 0
