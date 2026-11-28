"""Tests for V3-native forensic baseline management."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kasevra.collectors.acquisition import acquire_files
from kasevra.integrity.baseline_v3 import (
    BaselineV3Error,
    compare_v3_baseline,
    create_v3_baseline,
)


def _collection(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "source.txt"
    source.write_text("Original forensic evidence\n", encoding="utf-8")
    collection = tmp_path / "collection"
    acquire_files(source, collection)
    return source, collection


def test_v3_baseline_round_trip_passes(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = create_v3_baseline(collection, tmp_path / "baseline.json")
    report = compare_v3_baseline(baseline, collection)
    assert report["format"] == "kasevra-baseline-comparison-v3"
    assert report["summary"]["overall_status"] == "PASS"
    assert report["summary"]["PASS"] == 1


def test_v3_baseline_detects_modified_evidence(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = create_v3_baseline(collection, tmp_path / "baseline.json")
    (collection / "source.txt").write_text("Modified evidence\n", encoding="utf-8")
    report = compare_v3_baseline(baseline, collection)
    assert report["summary"]["overall_status"] == "FAIL"
    assert report["file_results"][0]["status"] == "MODIFIED"


def test_v3_baseline_detects_missing_evidence(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = create_v3_baseline(collection, tmp_path / "baseline.json")
    (collection / "source.txt").unlink()
    report = compare_v3_baseline(baseline, collection)
    assert report["summary"]["overall_status"] == "FAIL"
    assert report["file_results"][0]["status"] == "MISSING"


def test_v3_baseline_detects_unexpected_disk_file(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = create_v3_baseline(collection, tmp_path / "baseline.json")
    (collection / "unexpected.bin").write_bytes(b"unexpected")
    report = compare_v3_baseline(baseline, collection)
    assert report["summary"]["overall_status"] == "FAIL"
    assert any(item["status"] == "UNEXPECTED" for item in report["file_results"])


def test_v3_baseline_detects_tampering(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = create_v3_baseline(collection, tmp_path / "baseline.json")
    data = json.loads(baseline.read_text(encoding="utf-8"))
    data["entries"][0]["sha256"] = "0" * 64
    baseline.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BaselineV3Error, match="digest verification failed"):
        compare_v3_baseline(baseline, collection)


def test_v3_baseline_refuses_to_overwrite(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = tmp_path / "baseline.json"
    create_v3_baseline(collection, baseline)
    original = baseline.read_bytes()
    with pytest.raises(FileExistsError):
        create_v3_baseline(collection, baseline)
    assert baseline.read_bytes() == original


def test_v3_baseline_rejects_symlink_baseline(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    real = create_v3_baseline(collection, tmp_path / "real.json")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(BaselineV3Error, match="non-symlink"):
        compare_v3_baseline(link, collection)


def test_v3_baseline_rejects_case_mismatch(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    baseline = create_v3_baseline(collection, tmp_path / "baseline.json")
    other_source = tmp_path / "other.txt"
    other_source.write_text("Different case\n", encoding="utf-8")
    other_collection = tmp_path / "other-collection"
    acquire_files(other_source, other_collection)
    with pytest.raises(BaselineV3Error, match="case IDs do not match"):
        compare_v3_baseline(baseline, other_collection)


def test_v3_baseline_rejects_invalid_manifest(tmp_path: Path) -> None:
    _, collection = _collection(tmp_path)
    (collection / "manifest-v3.json").write_text("{}", encoding="utf-8")
    with pytest.raises((ValueError, BaselineV3Error)):
        create_v3_baseline(collection, tmp_path / "baseline.json")
