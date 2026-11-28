"""Tests for secure V3 evidence storage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kasevra.collectors.storage_v3 import (
    MANIFEST_NAME,
    SecureStorageV3Error,
    store_evidence_v3,
    verify_evidence_storage_v3,
)


def test_store_and_verify_selected_file(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"forensic evidence")
    destination = tmp_path / "stored"
    result = store_evidence_v3([source], destination)
    assert result == destination
    assert (destination / source.name).read_bytes() == source.read_bytes()
    report = verify_evidence_storage_v3(destination)
    assert report["overall_status"] == "PASS"
    assert report["summary"]["verified_files"] == 1
    assert (destination / MANIFEST_NAME).is_file()


def test_store_recursive_directory_deterministically(tmp_path: Path) -> None:
    source = tmp_path / "evidence"
    (source / "nested").mkdir(parents=True)
    (source / "a.bin").write_bytes(b"a")
    (source / "nested" / "b.bin").write_bytes(b"b")
    destination = tmp_path / "stored"
    store_evidence_v3([source], destination)
    manifest = json.loads((destination / MANIFEST_NAME).read_text())
    assert [entry["path"] for entry in manifest["entries"]] == ["a.bin", "nested/b.bin"]
    assert manifest["network_accessed"] is False


def test_store_does_not_modify_source(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    original = b"preserve source"
    source.write_bytes(original)
    store_evidence_v3([source], tmp_path / "stored")
    assert source.read_bytes() == original


def test_refuses_existing_destination(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"x")
    destination = tmp_path / "stored"
    destination.mkdir()
    marker = destination / "keep.txt"
    marker.write_text("preserve")
    with pytest.raises(FileExistsError):
        store_evidence_v3([source], destination)
    assert marker.read_text() == "preserve"


def test_refuses_source_symlink(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"x")
    link = tmp_path / "link.bin"
    link.symlink_to(source)
    with pytest.raises(SecureStorageV3Error, match="Symlink source"):
        store_evidence_v3([link], tmp_path / "stored")


def test_refuses_nested_symlink(tmp_path: Path) -> None:
    source = tmp_path / "evidence"
    source.mkdir()
    (source / "real.bin").write_bytes(b"x")
    (source / "link.bin").symlink_to(source / "real.bin")
    with pytest.raises(SecureStorageV3Error, match="Symlink source entry"):
        store_evidence_v3([source], tmp_path / "stored")
    assert not (tmp_path / "stored").exists()


def test_refuses_oversized_source_and_cleans_partial_destination(
    tmp_path: Path,
) -> None:
    source = tmp_path / "large.bin"
    source.write_bytes(b"12345")
    destination = tmp_path / "stored"
    with pytest.raises(SecureStorageV3Error, match="size limit"):
        store_evidence_v3([source], destination, max_file_bytes=4)
    assert not destination.exists()


def test_refuses_colliding_selected_paths(tmp_path: Path) -> None:
    first = tmp_path / "one"
    second = tmp_path / "two"
    first.mkdir()
    second.mkdir()
    (first / "same.bin").write_bytes(b"1")
    (second / "same.bin").write_bytes(b"2")
    with pytest.raises(SecureStorageV3Error, match="colliding"):
        store_evidence_v3([first, second], tmp_path / "stored")
    assert not (tmp_path / "stored").exists()


def test_refuses_destination_inside_selected_directory(tmp_path: Path) -> None:
    source = tmp_path / "evidence"
    source.mkdir()
    (source / "a.bin").write_bytes(b"a")
    with pytest.raises(SecureStorageV3Error, match="outside selected sources"):
        store_evidence_v3([source], source / "stored")


def test_verification_detects_modified_missing_and_unexpected(tmp_path: Path) -> None:
    source = tmp_path / "evidence"
    source.mkdir()
    (source / "a.bin").write_bytes(b"a")
    (source / "b.bin").write_bytes(b"b")
    destination = tmp_path / "stored"
    store_evidence_v3([source], destination)
    (destination / "a.bin").write_bytes(b"changed")
    (destination / "b.bin").unlink()
    (destination / "extra.bin").write_bytes(b"extra")
    report = verify_evidence_storage_v3(destination)
    statuses = {item["path"]: item["status"] for item in report["file_results"]}
    assert report["overall_status"] == "FAIL"
    assert statuses["a.bin"] == "MODIFIED"
    assert statuses["b.bin"] == "MISSING"
    assert statuses["extra.bin"] == "UNEXPECTED"


def test_verification_rejects_manifest_duplicate_json_keys(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"x")
    destination = tmp_path / "stored"
    store_evidence_v3([source], destination)
    (destination / MANIFEST_NAME).write_text('{"format":"one","format":"two"}')
    with pytest.raises(SecureStorageV3Error, match="Duplicate JSON"):
        verify_evidence_storage_v3(destination)


def test_verification_rejects_tampered_manifest_digest(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"x")
    destination = tmp_path / "stored"
    store_evidence_v3([source], destination)
    path = destination / MANIFEST_NAME
    data = json.loads(path.read_text())
    data["entries"][0]["size_bytes"] = 999
    path.write_text(json.dumps(data))
    with pytest.raises(SecureStorageV3Error, match="digest verification failed"):
        verify_evidence_storage_v3(destination)


def test_verification_rejects_symlink_destination(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"x")
    destination = tmp_path / "stored"
    store_evidence_v3([source], destination)
    link = tmp_path / "link"
    link.symlink_to(destination, target_is_directory=True)
    with pytest.raises(SecureStorageV3Error, match="non-symlink directory"):
        verify_evidence_storage_v3(link)


def test_rejects_empty_sources_and_invalid_limit(tmp_path: Path) -> None:
    with pytest.raises(SecureStorageV3Error, match="explicitly selected"):
        store_evidence_v3([], tmp_path / "empty")
    source = tmp_path / "source.bin"
    source.write_bytes(b"x")
    with pytest.raises(SecureStorageV3Error, match="positive integer"):
        store_evidence_v3([source], tmp_path / "stored", max_file_bytes=0)


def test_storage_manifest_has_expected_provenance_fields(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"evidence")
    destination = tmp_path / "stored"
    store_evidence_v3([source], destination)
    manifest = json.loads((destination / MANIFEST_NAME).read_text())
    assert manifest["format"] == "kasevra-secure-evidence-storage-v3"
    assert manifest["schema_version"] == "3.0.0"
    assert manifest["storage_mode"] == "offline_copy"
    assert manifest["network_accessed"] is False
    assert manifest["entries"][0]["size_bytes"] == 8
    assert len(manifest["entries"][0]["sha256"]) == 64
