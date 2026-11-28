"""Tests for secure V3 evidence packaging and portability."""

import json
import stat
import zipfile

import pytest

from kasevra.collectors.packaging_v3 import (
    MANIFEST_NAME,
    PackageError,
    create_evidence_package,
    verify_evidence_package,
)


def make_source(tmp_path):
    source = tmp_path / "evidence"
    source.mkdir()
    (source / "alpha.txt").write_text("alpha evidence", encoding="utf-8")
    nested = source / "nested"
    nested.mkdir()
    (nested / "beta.bin").write_bytes(b"\x00\x01\x02")
    return source


def test_package_round_trip_without_extraction(tmp_path):
    source = make_source(tmp_path)
    package = tmp_path / "evidence.zip"
    created = create_evidence_package(source, package)
    verified = verify_evidence_package(package)
    assert created["status"] == "created"
    assert created["file_count"] == 2
    assert verified["status"] == "verified"
    assert verified["network_accessed"] is False
    assert verified["extracted"] is False


def test_package_is_deterministic(tmp_path):
    source = make_source(tmp_path)
    first = tmp_path / "first.zip"
    second = tmp_path / "second.zip"
    create_evidence_package(source, first)
    create_evidence_package(source, second)
    assert first.read_bytes() == second.read_bytes()


def test_package_does_not_overwrite_existing_output(tmp_path):
    source = make_source(tmp_path)
    output = tmp_path / "existing.zip"
    output.write_bytes(b"preserve")
    with pytest.raises(FileExistsError):
        create_evidence_package(source, output)
    assert output.read_bytes() == b"preserve"


def test_source_evidence_remains_unchanged(tmp_path):
    source = make_source(tmp_path)
    original = (source / "alpha.txt").read_bytes()
    create_evidence_package(source, tmp_path / "evidence.zip")
    assert (source / "alpha.txt").read_bytes() == original


def test_rejects_symlink_in_source(tmp_path):
    source = make_source(tmp_path)
    target = tmp_path / "outside.txt"
    target.write_text("outside", encoding="utf-8")
    (source / "linked.txt").symlink_to(target)
    with pytest.raises(PackageError, match="regular files"):
        create_evidence_package(source, tmp_path / "evidence.zip")


def test_rejects_output_inside_source(tmp_path):
    source = make_source(tmp_path)
    with pytest.raises(PackageError, match="inside"):
        create_evidence_package(source, source / "package.zip")


def test_detects_evidence_tampering(tmp_path):
    source = make_source(tmp_path)
    package = tmp_path / "evidence.zip"
    create_evidence_package(source, package)
    tampered = tmp_path / "tampered.zip"
    with (
        zipfile.ZipFile(package) as original,
        zipfile.ZipFile(tampered, "w", compression=zipfile.ZIP_DEFLATED) as changed,
    ):
        for info in original.infolist():
            data = original.read(info.filename)
            if info.filename == "alpha.txt":
                data = b"ALPHA evidence"
            changed.writestr(info, data)
    with pytest.raises(PackageError, match="integrity check failed"):
        verify_evidence_package(tampered)


def test_detects_missing_archive_entry(tmp_path):
    source = make_source(tmp_path)
    package = tmp_path / "evidence.zip"
    create_evidence_package(source, package)
    broken = tmp_path / "missing.zip"
    with zipfile.ZipFile(package) as original, zipfile.ZipFile(broken, "w") as changed:
        for info in original.infolist():
            if info.filename != "alpha.txt":
                changed.writestr(info, original.read(info.filename))
    with pytest.raises(PackageError, match="contents do not match"):
        verify_evidence_package(broken)


def test_rejects_traversal_archive_path(tmp_path):
    package = tmp_path / "traversal.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("../escape.txt", b"unsafe")
    with pytest.raises(PackageError, match="Unsafe archive path"):
        verify_evidence_package(package)


def test_rejects_duplicate_archive_entries(tmp_path):
    package = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("same.txt", b"one")
        archive.writestr("same.txt", b"two")
    with pytest.raises(PackageError, match="Duplicate archive entry"):
        verify_evidence_package(package)


def test_rejects_manifest_tampering(tmp_path):
    source = make_source(tmp_path)
    package = tmp_path / "evidence.zip"
    create_evidence_package(source, package)
    tampered = tmp_path / "manifest-tampered.zip"
    with (
        zipfile.ZipFile(package) as original,
        zipfile.ZipFile(tampered, "w") as changed,
    ):
        for info in original.infolist():
            data = original.read(info.filename)
            if info.filename == MANIFEST_NAME:
                manifest = json.loads(data)
                manifest["entries"][0]["sha256"] = "0" * 64
                data = json.dumps(manifest).encode()
            changed.writestr(info, data)
    with pytest.raises(PackageError, match="manifest integrity"):
        verify_evidence_package(tampered)


def test_rejects_symlink_package_file(tmp_path):
    source = make_source(tmp_path)
    package = tmp_path / "evidence.zip"
    create_evidence_package(source, package)
    link = tmp_path / "linked.zip"
    link.symlink_to(package)
    with pytest.raises(PackageError, match="non-symlink"):
        verify_evidence_package(link)


def test_rejects_duplicate_json_manifest_keys(tmp_path):
    package = tmp_path / "duplicate-key.zip"
    manifest = (
        b'{"format":"kasevra-evidence-package-v1",'
        b'"format":"kasevra-evidence-package-v1"}'
    )
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr(MANIFEST_NAME, manifest)
    with pytest.raises(PackageError, match="Duplicate JSON key"):
        verify_evidence_package(package)


def test_rejects_non_regular_archive_entry(tmp_path):
    package = tmp_path / "special.zip"
    with zipfile.ZipFile(package, "w") as archive:
        info = zipfile.ZipInfo("special")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, b"target")
    with pytest.raises(PackageError, match="Unsupported archive entry type"):
        verify_evidence_package(package)


def test_empty_source_directory_is_supported(tmp_path):
    source = tmp_path / "empty"
    source.mkdir()
    package = tmp_path / "empty.zip"
    result = create_evidence_package(source, package)
    assert result["file_count"] == 0
    assert verify_evidence_package(package)["status"] == "verified"
