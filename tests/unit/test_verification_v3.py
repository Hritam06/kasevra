"""Regression tests for V3 collection integrity verification."""

from __future__ import annotations

import json
from pathlib import Path

from kasevra.collectors.acquisition import acquire_files
from kasevra.integrity.verification_v3 import verify_v3_collection


def _create_collection(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "source.txt"
    source.write_text("Original forensic evidence\n", encoding="utf-8")
    collection = tmp_path / "collection"
    acquire_files(source, collection)
    return source, collection


def test_v3_collection_verification_passes(tmp_path: Path) -> None:
    _, collection = _create_collection(tmp_path)

    report = verify_v3_collection(collection)

    assert report["format"] == "kasevra-verification-report-v3"
    assert report["manifest_v3_integrity"] == "PASS"
    assert report["manifest_v2_integrity"] == "PASS"
    assert report["summary"]["overall_status"] == "PASS"
    assert report["summary"]["PASS"] == 1


def test_v3_collection_verification_detects_evidence_tampering(
    tmp_path: Path,
) -> None:
    _, collection = _create_collection(tmp_path)
    evidence_file = collection / "source.txt"
    evidence_file.write_text("Altered evidence\n", encoding="utf-8")

    report = verify_v3_collection(collection)

    assert report["manifest_v3_integrity"] == "PASS"
    assert report["manifest_v2_integrity"] == "PASS"
    assert report["summary"]["overall_status"] == "FAIL"
    assert any(item["status"] == "MODIFIED" for item in report["file_results"])


def test_v3_collection_verification_detects_manifest_tampering(
    tmp_path: Path,
) -> None:
    _, collection = _create_collection(tmp_path)
    manifest_path = collection / "manifest-v3.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "manifest_digest" in manifest
    manifest["manifest_digest"] = "0" * 64
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    report = verify_v3_collection(collection)

    assert report["manifest_v3_integrity"] == "ERROR"
    assert report["summary"]["overall_status"] == "ERROR"


def test_v3_collection_verification_rejects_missing_v3_manifest(
    tmp_path: Path,
) -> None:
    _, collection = _create_collection(tmp_path)
    (collection / "manifest-v3.json").unlink()

    report = verify_v3_collection(collection)

    assert report["manifest_v3_integrity"] == "ERROR"
    assert report["summary"]["overall_status"] == "ERROR"
