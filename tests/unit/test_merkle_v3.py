"""Tests for V3 Merkle-tree evidence integrity and inclusion proofs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kasevra.collectors.acquisition import acquire_files
from kasevra.integrity.merkle_v3 import (
    MerkleV3Error,
    create_v3_merkle_tree,
    verify_v3_merkle_inclusion,
    verify_v3_merkle_tree,
)


def _collection(tmp_path: Path, count: int = 1) -> Path:
    sources = []
    for index in range(count):
        source = tmp_path / f"source-{index}.txt"
        source.write_text(f"Evidence record {index}\n", encoding="utf-8")
        sources.append(source)
    collection = tmp_path / "collection"
    acquire_files(sources, collection)
    return collection


def test_merkle_tree_round_trip_and_inclusion_proof(tmp_path: Path) -> None:
    collection = _collection(tmp_path, 3)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")

    report = verify_v3_merkle_tree(tree, collection)
    assert report["format"] == "kasevra-merkle-verification-report-v3"
    assert report["merkle_integrity"] == "PASS"
    assert report["summary"]["overall_status"] == "PASS"
    assert report["summary"]["PASS"] == 3

    evidence_id = json.loads(
        (collection / "manifest-v3.json").read_text(encoding="utf-8")
    )["v2_manifest"]["evidence"][0]["evidence_id"]
    proof = verify_v3_merkle_inclusion(tree, evidence_id)
    assert proof["verified"] is True
    assert proof["merkle_root"] == report["merkle_root"]


def test_merkle_tree_handles_odd_leaf_count(tmp_path: Path) -> None:
    collection = _collection(tmp_path, 3)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    data = json.loads(tree.read_text(encoding="utf-8"))
    assert len(data["leaf_hashes"]) == 3
    assert (
        verify_v3_merkle_tree(tree, collection)["summary"]["overall_status"] == "PASS"
    )


def test_merkle_tree_handles_even_leaf_count(tmp_path: Path) -> None:
    collection = _collection(tmp_path, 4)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    assert verify_v3_merkle_tree(tree, collection)["summary"]["PASS"] == 4


def test_empty_merkle_tree_has_deterministic_root(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    manifest_path = collection / "manifest-v3.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["v2_manifest"]["evidence"] = []
    from kasevra.integrity.canonical import manifest_sha256

    manifest["v2_manifest"]["manifest_digest"] = manifest_sha256(
        manifest["v2_manifest"]
    )
    manifest["v2_manifest_digest"] = manifest["v2_manifest"]["manifest_digest"]
    manifest.pop("manifest_digest")
    manifest["manifest_digest"] = manifest_sha256(manifest)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (collection / "source-0.txt").unlink()

    tree = create_v3_merkle_tree(collection, tmp_path / "empty-tree.json")
    data = json.loads(tree.read_text(encoding="utf-8"))
    assert data["entry_count"] == 0
    assert data["leaf_hashes"] == []
    assert (
        verify_v3_merkle_tree(tree, collection)["summary"]["overall_status"] == "PASS"
    )


def test_creation_rejects_modified_evidence(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    (collection / "source-0.txt").write_text("Modified\n", encoding="utf-8")
    with pytest.raises(MerkleV3Error, match="does not match its manifest"):
        create_v3_merkle_tree(collection, tmp_path / "tree.json")


def test_verification_detects_modified_evidence(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    (collection / "source-0.txt").write_text("Modified\n", encoding="utf-8")
    report = verify_v3_merkle_tree(tree, collection)
    assert report["summary"]["overall_status"] == "FAIL"
    assert report["file_results"][0]["status"] == "MODIFIED"


def test_verification_detects_missing_evidence(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    (collection / "source-0.txt").unlink()
    report = verify_v3_merkle_tree(tree, collection)
    assert report["summary"]["overall_status"] == "FAIL"
    assert report["file_results"][0]["status"] == "MISSING"


def test_creation_rejects_unexpected_files(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    (collection / "unexpected.bin").write_bytes(b"unexpected")
    with pytest.raises(MerkleV3Error, match="unexpected evidence"):
        create_v3_merkle_tree(collection, tmp_path / "tree.json")


def test_verification_detects_unexpected_files(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    (collection / "unexpected.bin").write_bytes(b"unexpected")
    report = verify_v3_merkle_tree(tree, collection)
    assert report["summary"]["overall_status"] == "FAIL"
    assert any(item["status"] == "UNEXPECTED" for item in report["file_results"])


def test_tree_refuses_to_overwrite_existing_file(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    original = tree.read_bytes()
    with pytest.raises(FileExistsError):
        create_v3_merkle_tree(collection, tree)
    assert tree.read_bytes() == original


def test_tree_rejects_symlink_input(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    real = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(MerkleV3Error, match="non-symlink"):
        verify_v3_merkle_tree(link, collection)


def test_tree_detects_tampered_root_or_digest(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    data = json.loads(tree.read_text(encoding="utf-8"))
    data["merkle_root"] = "0" * 64
    tree.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(MerkleV3Error, match="leaf or root verification failed"):
        verify_v3_merkle_tree(tree, collection)


def test_tree_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    tree.write_text('{"format":"one","format":"two"}', encoding="utf-8")
    with pytest.raises(MerkleV3Error, match="Duplicate JSON"):
        verify_v3_merkle_tree(tree, collection)


def test_inclusion_proof_rejects_unknown_evidence_id(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    tree = create_v3_merkle_tree(collection, tmp_path / "tree.json")
    with pytest.raises(MerkleV3Error, match="missing or ambiguous"):
        verify_v3_merkle_inclusion(tree, "unknown-evidence")


def test_tree_output_must_be_outside_collection(tmp_path: Path) -> None:
    collection = _collection(tmp_path)
    with pytest.raises(MerkleV3Error, match="outside"):
        create_v3_merkle_tree(collection, collection / "tree.json")
