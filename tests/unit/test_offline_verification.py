"""Tests for independent offline verification and report persistence."""

import json
import os

import pytest

from kasevra.collectors.acquisition import acquire_files
from kasevra.integrity.offline import (
    OFFLINE_REPORT_FORMAT,
    OfflineVerificationError,
    verify_offline_collection,
    write_offline_report,
)


def create_collection(tmp_path):
    source = tmp_path / "evidence.txt"
    source.write_text("Offline forensic evidence\n", encoding="utf-8")
    collection = tmp_path / "collection"
    acquire_files(source, collection)
    return collection


def test_offline_verification_returns_portable_report(tmp_path):
    collection = create_collection(tmp_path)

    report = verify_offline_collection(collection)

    assert report["format"] == OFFLINE_REPORT_FORMAT
    assert report["verification_mode"] == "offline"
    assert report["network_accessed"] is False
    assert report["overall_status"] == "PASS"
    assert report["verification"]["manifest_v3_integrity"] == "PASS"
    assert report["verification"]["manifest_v2_integrity"] == "PASS"


def test_offline_verification_saves_json_report(tmp_path):
    collection = create_collection(tmp_path)
    output = tmp_path / "verification-report.json"

    report = verify_offline_collection(collection, report_path=output)

    saved = json.loads(output.read_text(encoding="utf-8"))
    assert saved["format"] == OFFLINE_REPORT_FORMAT
    assert saved["overall_status"] == "PASS"
    assert report["report_path"] == str(output.absolute())
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600


def test_offline_report_refuses_to_overwrite(tmp_path):
    output = tmp_path / "existing.json"
    output.write_text("preserve this", encoding="utf-8")

    with pytest.raises(OfflineVerificationError):
        write_offline_report({"format": OFFLINE_REPORT_FORMAT}, output)

    assert output.read_text(encoding="utf-8") == "preserve this"


def test_offline_report_refuses_symlink_output(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text("preserve this", encoding="utf-8")
    link = tmp_path / "report.json"
    link.symlink_to(outside)

    with pytest.raises(OfflineVerificationError):
        write_offline_report({"format": OFFLINE_REPORT_FORMAT}, link)

    assert outside.read_text(encoding="utf-8") == "preserve this"


def test_offline_verification_reports_tampered_evidence(tmp_path):
    collection = create_collection(tmp_path)
    (collection / "evidence.txt").write_text("tampered\n", encoding="utf-8")

    report = verify_offline_collection(collection)

    assert report["verification"]["manifest_v3_integrity"] == "PASS"
    assert report["overall_status"] == "FAIL"
    assert any(
        item["status"] == "MODIFIED" for item in report["verification"]["file_results"]
    )


def test_offline_verification_reports_invalid_v3_manifest(tmp_path):
    collection = create_collection(tmp_path)
    (collection / "manifest-v3.json").write_text("{}", encoding="utf-8")

    report = verify_offline_collection(collection)

    assert report["verification"]["manifest_v3_integrity"] == "ERROR"
    assert report["overall_status"] == "ERROR"


def test_offline_report_rejects_non_json_values(tmp_path):
    with pytest.raises(OfflineVerificationError):
        write_offline_report({"unsafe": object()}, tmp_path / "invalid.json")
