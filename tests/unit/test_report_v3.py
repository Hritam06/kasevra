"""Tests for the V3 forensic reporting framework."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from kasevra.reporting.report_v3 import (
    REPORT_FORMAT,
    ForensicReportV3Error,
    build_forensic_report,
    render_report_html,
    render_report_json,
    save_report_json,
    verify_forensic_report,
)

MANIFEST_DIGEST = "a" * 64
TIMESTAMP = "2026-11-28T10:00:00+00:00"


def make_report(**overrides: object) -> dict:
    values: dict = {
        "case_id": "CASE-001",
        "collection_manifest_digest": MANIFEST_DIGEST,
        "sections": {
            "verification": {"status": "PASS"},
            "custody": {"events": 3},
            "timeline": {"events": []},
        },
        "generated_at": TIMESTAMP,
    }
    values.update(overrides)
    return build_forensic_report(**values)


def test_builds_versioned_report() -> None:
    report = make_report()
    assert report["format"] == REPORT_FORMAT
    assert report["schema_version"] == "3.0.0"
    assert report["case_id"] == "CASE-001"
    assert report["collection_manifest_digest"] == MANIFEST_DIGEST
    assert verify_forensic_report(report)


def test_report_digest_is_deterministic_for_same_inputs() -> None:
    first = make_report()
    second = make_report()
    assert first == second
    assert first["report_digest"] == second["report_digest"]


def test_report_digest_changes_when_section_changes() -> None:
    first = make_report()
    second = make_report(sections={"verification": {"status": "FAIL"}})
    assert first["report_digest"] != second["report_digest"]


def test_verification_detects_modified_report() -> None:
    report = make_report()
    report["sections"]["verification"]["status"] = "FAIL"
    assert not verify_forensic_report(report)


def test_verification_rejects_missing_digest() -> None:
    report = make_report()
    del report["report_digest"]
    assert not verify_forensic_report(report)


def test_rejects_empty_case_id() -> None:
    with pytest.raises(ForensicReportV3Error, match="case_id"):
        make_report(case_id=" ")


def test_rejects_invalid_manifest_digest() -> None:
    with pytest.raises(ForensicReportV3Error, match="SHA-256"):
        make_report(collection_manifest_digest="invalid")


def test_rejects_invalid_section_names() -> None:
    with pytest.raises(ForensicReportV3Error, match="section name"):
        make_report(sections={"Invalid Name": {"status": "PASS"}})


def test_rejects_non_json_section_data() -> None:
    with pytest.raises(ForensicReportV3Error, match="unsupported"):
        make_report(sections={"findings": {"value": object()}})


def test_rejects_non_finite_section_data() -> None:
    with pytest.raises(ForensicReportV3Error, match="non-finite"):
        make_report(sections={"findings": {"value": float("nan")}})


def test_rejects_timestamp_without_timezone() -> None:
    with pytest.raises(ForensicReportV3Error, match="timezone"):
        make_report(generated_at="2026-11-28T10:00:00")


def test_json_export_is_valid_and_portable() -> None:
    report = make_report()
    serialized = render_report_json(report)
    assert json.loads(serialized) == report
    assert render_report_json(report, pretty=False)


def test_json_export_rejects_modified_report() -> None:
    report = make_report()
    report["case_id"] = "ALTERED"
    with pytest.raises(ForensicReportV3Error, match="invalid or modified"):
        render_report_json(report)


def test_html_export_escapes_untrusted_content() -> None:
    report = make_report(sections={"findings": {"note": "<script>alert(1)</script>"}})
    rendered = render_report_html(report)
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "CASE-001" in rendered


def test_save_report_creates_restrictive_file(tmp_path: Path) -> None:
    report = make_report()
    destination = tmp_path / "report.json"
    saved = save_report_json(report, destination)
    assert saved == destination
    assert json.loads(saved.read_text(encoding="utf-8")) == report
    if os.name == "posix":
        assert saved.stat().st_mode & 0o777 == 0o600


def test_save_report_refuses_to_overwrite(tmp_path: Path) -> None:
    destination = tmp_path / "report.json"
    destination.write_text("original", encoding="utf-8")
    with pytest.raises(FileExistsError):
        save_report_json(make_report(), destination)
    assert destination.read_text(encoding="utf-8") == "original"


def test_save_report_rejects_symlink_destination(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text("original", encoding="utf-8")
    link = tmp_path / "report.json"
    link.symlink_to(target)
    with pytest.raises(FileExistsError):
        save_report_json(make_report(), link)
    assert target.read_text(encoding="utf-8") == "original"


def test_save_report_rejects_symlink_parent(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(ForensicReportV3Error, match="non-symlink"):
        save_report_json(make_report(), link / "report.json")


def test_empty_sections_are_supported() -> None:
    report = make_report(sections={})
    assert report["sections"] == {}
    assert verify_forensic_report(report)


def test_verification_rejects_unknown_report_format() -> None:
    report = make_report()
    report["format"] = "unknown"
    assert not verify_forensic_report(report)
