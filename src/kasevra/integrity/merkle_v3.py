"""Deterministic Merkle-tree evidence integrity for KASEVRA V3."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from kasevra.integrity.canonical import canonical_json_bytes, canonical_sha256
from kasevra.integrity.manifest_v3 import load_manifest_v3

FORMAT = "kasevra-merkle-evidence-tree-v3"
SCHEMA_VERSION = "3.0.0"
MAX_TREE_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 100_000
CHUNK_SIZE = 1024 * 1024
LEAF_DOMAIN = b"KASEVRA-MERKLE-LEAF-V1\x00"
NODE_DOMAIN = b"KASEVRA-MERKLE-NODE-V1\x00"
EMPTY_DOMAIN = b"KASEVRA-MERKLE-EMPTY-V1\x00"
MANIFEST_NAMES = {"manifest.json", "manifest-v2.json", "manifest-v3.json"}
HEX = frozenset("0123456789abcdef")


class MerkleV3Error(ValueError):
    """Raised when a V3 Merkle tree or its source collection is invalid."""


def _digest(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in HEX for character in value)
    ):
        raise MerkleV3Error(f"Invalid SHA-256 value for {field}")
    return value


def _safe_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise MerkleV3Error("Evidence path must be a safe relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise MerkleV3Error(
            "Evidence path must not be absolute or traverse directories"
        )
    if path.parts and ":" in path.parts[0]:
        raise MerkleV3Error("Evidence path contains a drive-qualified component")
    return path.as_posix()


def _collection(
    collection: str | Path,
) -> tuple[Path, dict[str, Any], list[dict[str, Any]]]:
    root = Path(collection).expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise MerkleV3Error("Collection must be an existing, non-symlink directory")

    manifest_path = root / "manifest-v3.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise MerkleV3Error("V3 manifest is missing or is not a regular file")

    manifest = load_manifest_v3(manifest_path)
    parent = manifest["v2_manifest"]
    case = parent.get("case")
    evidence = parent.get("evidence")
    if not isinstance(case, dict) or not isinstance(case.get("case_id"), str):
        raise MerkleV3Error("V3 manifest has no valid case identity")
    if not isinstance(evidence, list) or len(evidence) > MAX_ENTRIES:
        raise MerkleV3Error("V3 manifest evidence list is invalid or too large")

    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for item in evidence:
        if not isinstance(item, dict):
            raise MerkleV3Error("V2 evidence record must be an object")
        if item.get("status") != "collected":
            continue
        evidence_id = item.get("evidence_id")
        relative_path = _safe_relative_path(item.get("relative_path"))
        size = item.get("size_bytes")
        sha256 = _digest(item.get("sha256"), "evidence")
        if not isinstance(evidence_id, str) or not evidence_id:
            raise MerkleV3Error("Collected evidence has an invalid evidence ID")
        if evidence_id in seen_ids or relative_path.casefold() in seen_paths:
            raise MerkleV3Error("Duplicate evidence IDs or paths are not permitted")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise MerkleV3Error("Collected evidence has an invalid size")
        seen_ids.add(evidence_id)
        seen_paths.add(relative_path.casefold())
        entries.append(
            {
                "evidence_id": evidence_id,
                "relative_path": relative_path,
                "size_bytes": size,
                "sha256": sha256,
            }
        )

    entries.sort(key=lambda entry: (entry["relative_path"], entry["evidence_id"]))
    return root, manifest, entries


def _hash_file(root: Path, relative_path: str) -> tuple[int, str]:
    safe_path = _safe_relative_path(relative_path)
    current = root
    parts = PurePosixPath(safe_path).parts
    for part in parts[:-1]:
        current = current / part
        if current.is_symlink() or not current.is_dir():
            raise FileNotFoundError(safe_path)

    target = current / parts[-1]
    info = target.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise OSError("Evidence target is not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(target, flags)
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("Evidence target is not a regular file")
        while chunk := stream.read(CHUNK_SIZE):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _disk_files(root: Path) -> set[str]:
    found: set[str] = set()
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in directories if not (current_path / name).is_symlink()
        ]
        for name in files:
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if relative not in MANIFEST_NAMES:
                found.add(relative)
    return found


def _leaf_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(LEAF_DOMAIN + canonical_json_bytes(entry)).hexdigest()


def _parent_hash(left: str, right: str) -> str:
    return hashlib.sha256(
        NODE_DOMAIN + bytes.fromhex(left) + bytes.fromhex(right)
    ).hexdigest()


def _tree_hashes(entries: list[dict[str, Any]]) -> tuple[list[str], str]:
    leaves = [_leaf_hash(entry) for entry in entries]
    if not leaves:
        return leaves, hashlib.sha256(EMPTY_DOMAIN).hexdigest()

    level = leaves[:]
    while len(level) > 1:
        next_level: list[str] = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            next_level.append(_parent_hash(left, right))
        level = next_level
    return leaves, level[0]


def _proof(leaves: list[str], index: int) -> list[dict[str, str]]:
    proof: list[dict[str, str]] = []
    level = leaves[:]
    position = index
    while len(level) > 1:
        if position % 2:
            proof.append({"side": "left", "sha256": level[position - 1]})
        else:
            sibling = position + 1 if position + 1 < len(level) else position
            proof.append({"side": "right", "sha256": level[sibling]})
        next_level: list[str] = []
        for offset in range(0, len(level), 2):
            left = level[offset]
            right = level[offset + 1] if offset + 1 < len(level) else left
            next_level.append(_parent_hash(left, right))
        level = next_level
        position //= 2
    return proof


def _payload(manifest: dict[str, Any], entries: list[dict[str, Any]]) -> dict[str, Any]:
    leaves, root = _tree_hashes(entries)
    parent = manifest["v2_manifest"]
    return {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "hash_algorithm": "SHA-256",
        "leaf_construction": "SHA256(KASEVRA-MERKLE-LEAF-V1 || canonical-entry)",
        "parent_construction": (
            "SHA256(KASEVRA-MERKLE-NODE-V1 || left || right); duplicate-last"
        ),
        "case_id": parent["case"]["case_id"],
        "source_manifest_v3_digest": manifest["manifest_digest"],
        "source_manifest_v2_digest": manifest["v2_manifest_digest"],
        "entry_count": len(entries),
        "entries": entries,
        "leaf_hashes": leaves,
        "merkle_root": root,
    }


def _write_new_file(destination: str | Path, payload: bytes) -> Path:
    path = Path(destination).expanduser().absolute()
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            view = memoryview(payload)
            while view:
                written = stream.write(view)
                if written is None or written <= 0:
                    raise OSError("Incomplete Merkle tree write")
                view = view[written:]
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path


def create_v3_merkle_tree(collection: str | Path, output_path: str | Path) -> Path:
    """Create a manifest-bound Merkle tree after independently hashing evidence."""
    root, manifest, entries = _collection(collection)
    destination = Path(output_path).expanduser().absolute()
    try:
        destination.relative_to(root)
    except ValueError:
        pass
    else:
        raise MerkleV3Error(
            "Merkle tree output must be outside the evidence collection"
        )

    expected = {entry["relative_path"] for entry in entries}
    actual = _disk_files(root)
    if actual != expected:
        raise MerkleV3Error("Collection contains missing or unexpected evidence files")

    for entry in entries:
        size, digest = _hash_file(root, entry["relative_path"])
        if size != entry["size_bytes"] or digest != entry["sha256"]:
            raise MerkleV3Error(
                f"Evidence does not match its manifest: {entry['relative_path']}"
            )

    tree = _payload(manifest, entries)
    tree["tree_digest"] = canonical_sha256(tree)
    serialized = canonical_json_bytes(tree) + b"\n"
    if len(serialized) > MAX_TREE_BYTES:
        raise MerkleV3Error("Merkle tree exceeds the maximum permitted size")
    return _write_new_file(destination, serialized)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise MerkleV3Error(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _load_tree(path: str | Path) -> dict[str, Any]:
    source = Path(path).expanduser().absolute()
    if source.is_symlink() or not source.is_file():
        raise MerkleV3Error("Merkle tree must be a non-symlink regular file")
    try:
        if source.stat().st_size > MAX_TREE_BYTES:
            raise MerkleV3Error("Merkle tree exceeds the maximum permitted size")
        with source.open("rb") as stream:
            raw = stream.read(MAX_TREE_BYTES + 1)
        if len(raw) > MAX_TREE_BYTES:
            raise MerkleV3Error("Merkle tree exceeds the maximum permitted size")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except MerkleV3Error:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MerkleV3Error("Merkle tree could not be read as valid JSON") from exc

    required = {
        "format",
        "schema_version",
        "hash_algorithm",
        "leaf_construction",
        "parent_construction",
        "case_id",
        "source_manifest_v3_digest",
        "source_manifest_v2_digest",
        "entry_count",
        "entries",
        "leaf_hashes",
        "merkle_root",
        "tree_digest",
    }
    if not isinstance(data, dict) or set(data) != required:
        raise MerkleV3Error("Merkle tree has missing or unexpected fields")
    if data["format"] != FORMAT or data["schema_version"] != SCHEMA_VERSION:
        raise MerkleV3Error("Unsupported Merkle tree format or schema version")
    if data["hash_algorithm"] != "SHA-256":
        raise MerkleV3Error("Unsupported Merkle hash algorithm")
    if data["leaf_construction"] != (
        "SHA256(KASEVRA-MERKLE-LEAF-V1 || canonical-entry)"
    ):
        raise MerkleV3Error("Unsupported Merkle leaf construction")
    if data["parent_construction"] != (
        "SHA256(KASEVRA-MERKLE-NODE-V1 || left || right); duplicate-last"
    ):
        raise MerkleV3Error("Unsupported Merkle parent construction")
    if not isinstance(data["case_id"], str) or not data["case_id"]:
        raise MerkleV3Error("Merkle tree case ID is invalid")
    for field in (
        "source_manifest_v3_digest",
        "source_manifest_v2_digest",
        "merkle_root",
        "tree_digest",
    ):
        _digest(data[field], field)

    entries = data["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise MerkleV3Error("Merkle entries are invalid or too large")
    if (
        not isinstance(data["entry_count"], int)
        or isinstance(data["entry_count"], bool)
        or data["entry_count"] != len(entries)
    ):
        raise MerkleV3Error("Merkle entry count does not match entries")

    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {
            "evidence_id",
            "relative_path",
            "size_bytes",
            "sha256",
        }:
            raise MerkleV3Error("Merkle tree contains an invalid evidence entry")
        if not isinstance(entry["evidence_id"], str) or not entry["evidence_id"]:
            raise MerkleV3Error("Merkle evidence ID is invalid")
        path = _safe_relative_path(entry["relative_path"])
        if path.casefold() in seen_paths or entry["evidence_id"] in seen_ids:
            raise MerkleV3Error("Merkle tree contains duplicate evidence IDs or paths")
        if (
            not isinstance(entry["size_bytes"], int)
            or isinstance(entry["size_bytes"], bool)
            or entry["size_bytes"] < 0
        ):
            raise MerkleV3Error("Merkle evidence size is invalid")
        _digest(entry["sha256"], "evidence")
        seen_ids.add(entry["evidence_id"])
        seen_paths.add(path.casefold())

    if entries != sorted(
        entries, key=lambda entry: (entry["relative_path"], entry["evidence_id"])
    ):
        raise MerkleV3Error("Merkle entries are not in canonical order")

    leaves, root = _tree_hashes(entries)
    if data["leaf_hashes"] != leaves or data["merkle_root"] != root:
        raise MerkleV3Error("Merkle leaf or root verification failed")
    unsigned = dict(data)
    unsigned.pop("tree_digest")
    if canonical_sha256(unsigned) != data["tree_digest"]:
        raise MerkleV3Error("Merkle tree digest verification failed")
    return data


def verify_v3_merkle_tree(
    tree_path: str | Path, collection: str | Path
) -> dict[str, Any]:
    """Verify tree structure, manifest binding and on-disk evidence independently."""
    tree = _load_tree(tree_path)
    root, manifest, entries = _collection(collection)
    parent = manifest["v2_manifest"]

    if tree["case_id"] != parent["case"]["case_id"]:
        raise MerkleV3Error("Merkle tree and collection case IDs do not match")
    if tree["source_manifest_v3_digest"] != manifest["manifest_digest"]:
        raise MerkleV3Error(
            "Merkle tree and collection V3 manifest digests do not match"
        )
    if tree["source_manifest_v2_digest"] != manifest["v2_manifest_digest"]:
        raise MerkleV3Error(
            "Merkle tree and collection V2 manifest digests do not match"
        )
    if tree["entries"] != entries:
        raise MerkleV3Error("Merkle entries do not match the collection manifest")

    expected = {entry["relative_path"] for entry in entries}
    actual = _disk_files(root)
    file_results: list[dict[str, Any]] = []
    for entry in entries:
        result: dict[str, Any] = {
            "evidence_id": entry["evidence_id"],
            "relative_path": entry["relative_path"],
        }
        try:
            size, digest = _hash_file(root, entry["relative_path"])
            if size != entry["size_bytes"] or digest != entry["sha256"]:
                result["status"] = "MODIFIED"
            else:
                result["status"] = "PASS"
        except FileNotFoundError:
            result["status"] = "MISSING"
        except OSError as exc:
            result["status"] = "ERROR"
            result["error"] = f"{type(exc).__name__}: {exc}"
        file_results.append(result)

    unexpected = sorted(actual - expected)
    for relative_path in unexpected:
        file_results.append({"relative_path": relative_path, "status": "UNEXPECTED"})

    counts: dict[str, int] = {}
    for result in file_results:
        status = result["status"]
        counts[status] = counts.get(status, 0) + 1
    overall = (
        "PASS" if all(item["status"] == "PASS" for item in file_results) else "FAIL"
    )
    return {
        "format": "kasevra-merkle-verification-report-v3",
        "merkle_integrity": "PASS",
        "merkle_root": tree["merkle_root"],
        "tree_digest": tree["tree_digest"],
        "case_id": tree["case_id"],
        "entry_count": tree["entry_count"],
        "file_results": file_results,
        "summary": {"overall_status": overall, **counts},
        "limitations": [
            "Merkle proofs establish inclusion relative to the supplied tree root.",
            "An unsigned tree is not an independent trust anchor.",
            "SHA-256 consistency does not prove acquisition authenticity "
            "or real-world time.",
        ],
    }


def verify_v3_merkle_inclusion(
    tree_path: str | Path, evidence_id: str
) -> dict[str, Any]:
    """Verify one evidence leaf's inclusion in the supplied V3 Merkle root."""
    if not isinstance(evidence_id, str) or not evidence_id:
        raise MerkleV3Error("Evidence ID must be a non-empty string")
    tree = _load_tree(tree_path)
    matches = [
        index
        for index, entry in enumerate(tree["entries"])
        if entry["evidence_id"] == evidence_id
    ]
    if len(matches) != 1:
        raise MerkleV3Error("Evidence ID is missing or ambiguous in the Merkle tree")

    index = matches[0]
    proof = _proof(tree["leaf_hashes"], index)
    calculated = tree["leaf_hashes"][index]
    for sibling in proof:
        sibling_hash = _digest(sibling["sha256"], "proof sibling")
        if sibling["side"] == "left":
            calculated = _parent_hash(sibling_hash, calculated)
        elif sibling["side"] == "right":
            calculated = _parent_hash(calculated, sibling_hash)
        else:
            raise MerkleV3Error("Merkle inclusion proof has an invalid side")

    return {
        "evidence_id": evidence_id,
        "leaf_hash": tree["leaf_hashes"][index],
        "merkle_root": tree["merkle_root"],
        "proof": proof,
        "verified": calculated == tree["merkle_root"],
    }
