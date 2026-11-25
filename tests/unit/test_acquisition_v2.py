"""Security regression tests for V2 evidence acquisition."""

import json
from pathlib import Path

import pytest

from kasevra.collectors.acquisition import AcquisitionError, acquire_files


def test_nested_and_empty_files_are_acquired(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "nested").mkdir(parents=True)
    (source / "nested" / "data.bin").write_bytes(b"")
    (source / "sample.txt").write_bytes(b"KASEVRA")

    output = tmp_path / "collection"
    result = acquire_files(source, output, operator="tester")

    assert result["collection_status"] == "complete"
    assert result["collected_count"] == 2

    manifest = json.loads((output / "manifest-v2.json").read_text())
    assert manifest["manifest_digest"] == result["manifest_digest"]
    assert len(manifest["evidence"]) == 2


def test_symlink_is_not_acquired(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside evidence")
    (source / "linked.txt").symlink_to(outside)

    output = tmp_path / "collection"
    result = acquire_files(source, output)

    assert result["collection_status"] == "failed"
    assert result["collected_count"] == 0
    assert not (output / "linked.txt").exists()

    manifest = json.loads((output / "manifest-v2.json").read_text())
    assert manifest["evidence"][0]["status"] == "failed"


def test_oversized_file_is_recorded_as_failed(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "large.bin").write_bytes(b"0123456789")

    result = acquire_files(source, tmp_path / "collection", max_file_bytes=5)

    assert result["collection_status"] == "failed"
    assert result["error_count"] == 1


def test_partial_acquisition_is_explicit(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "good.txt").write_text("good")
    (source / "large.txt").write_text("too large")

    result = acquire_files(
        source,
        tmp_path / "collection",
        max_file_bytes=5,
    )

    assert result["collection_status"] == "partial"
    assert result["collected_count"] == 1
    assert result["error_count"] == 1


def test_existing_destination_is_never_overwritten(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "file.txt").write_text("evidence")

    output = tmp_path / "collection"
    output.mkdir()
    marker = output / "keep.txt"
    marker.write_text("preserve")

    with pytest.raises(AcquisitionError):
        acquire_files(source, output)

    assert marker.read_text() == "preserve"


def test_source_file_is_not_modified(tmp_path: Path) -> None:
    source = tmp_path / "evidence.txt"
    source.write_bytes(b"original evidence")
    original = source.read_bytes()

    acquire_files(source, tmp_path / "collection")

    assert source.read_bytes() == original


def test_v3_multiple_sources_are_namespaced_and_preserved(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    (first / "logs").mkdir(parents=True)
    (second / "logs").mkdir(parents=True)

    first_file = first / "logs" / "same.txt"
    second_file = second / "logs" / "same.txt"
    binary_file = second / "capture.bin"

    first_file.write_bytes(b"first source")
    second_file.write_bytes(b"second source")
    binary_file.write_bytes(bytes(range(256)))

    original = {
        first_file: first_file.read_bytes(),
        second_file: second_file.read_bytes(),
        binary_file: binary_file.read_bytes(),
    }

    output = tmp_path / "multi-source-collection"
    result = acquire_files([first, second], output, operator="v3-test")

    assert result["collection_status"] == "complete"
    assert result["source_count"] == 2
    assert result["collected_count"] == 3
    assert result["error_count"] == 0

    manifest = json.loads((output / "manifest-v2.json").read_text(encoding="utf-8"))
    entries = manifest["evidence"]

    assert len(entries) == 3
    paths = {entry["relative_path"] for entry in entries}
    assert "source-001-first/logs/same.txt" in paths
    assert "source-002-second/logs/same.txt" in paths
    assert "source-002-second/capture.bin" in paths

    for entry in entries:
        metadata = entry["metadata"]
        assert metadata["metadata_interpretation"].startswith("Observed")
        assert metadata["acquisition"]["method"] == "streamed-file-copy"
        assert metadata["acquisition"]["hash_algorithm"] == "SHA-256"
        assert metadata["filesystem_metadata"]["size_bytes"] == entry["size_bytes"]

    for source_file, original_bytes in original.items():
        assert source_file.read_bytes() == original_bytes

    assert (output / "source-001-first" / "logs" / "same.txt").read_bytes() == original[
        first_file
    ]
    assert (
        output / "source-002-second" / "logs" / "same.txt"
    ).read_bytes() == original[second_file]
    assert (output / "source-002-second" / "capture.bin").read_bytes() == original[
        binary_file
    ]


def test_v3_empty_source_sequence_is_rejected(tmp_path: Path) -> None:
    output = tmp_path / "empty-sources"

    with pytest.raises(AcquisitionError, match="At least one"):
        acquire_files([], output)

    assert not output.exists()


def test_v3_acquire_sources_requires_a_sequence(tmp_path: Path) -> None:
    from kasevra.collectors.acquisition import acquire_sources

    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")

    with pytest.raises(AcquisitionError, match="sequence"):
        acquire_sources(source, tmp_path / "collection")
