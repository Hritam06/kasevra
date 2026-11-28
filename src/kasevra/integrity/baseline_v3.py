"""V3-native forensic baseline creation and independent comparison."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from kasevra.integrity.canonical import canonical_json_bytes, canonical_sha256
from kasevra.integrity.manifest_v3 import load_manifest_v3

FORMAT = "kasevra-forensic-baseline-v3"
SCHEMA_VERSION = "3.0.0"
MAX_BASELINE_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_EVIDENCE = 100_000
_SHA256_LENGTH = 64
_MANIFEST_NAMES = {"manifest.json", "manifest-v2.json", "manifest-v3.json"}


class BaselineV3Error(ValueError):
    """Raised when a V3 baseline is invalid or unsafe to use."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BaselineV3Error(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _safe_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise BaselineV3Error("Evidence path must be a safe relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise BaselineV3Error(
            "Evidence path must not be absolute or traverse directories"
        )
    if path.parts and ":" in path.parts[0]:
        raise BaselineV3Error("Evidence path contains a drive-qualified component")
    return path.as_posix()


def _collection_root(collection: str | Path) -> Path:
    root = Path(collection).expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise BaselineV3Error("Collection must be an existing, non-symlink directory")
    return root


def _load_v3(collection: str | Path) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    root = _collection_root(collection)
    manifest_path = root / "manifest-v3.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise BaselineV3Error("V3 manifest is missing or is not a regular file")
    manifest = load_manifest_v3(manifest_path)
    if not isinstance(manifest, dict):
        raise BaselineV3Error("V3 manifest root must be an object")
    parent = manifest.get("v2_manifest")
    if not isinstance(parent, dict):
        raise BaselineV3Error("V3 manifest has no valid embedded V2 manifest")
    case = parent.get("case")
    evidence = parent.get("evidence")
    if not isinstance(case, dict) or not isinstance(case.get("case_id"), str):
        raise BaselineV3Error("V3 manifest has no valid case identity")
    if not isinstance(evidence, list) or len(evidence) > MAX_MANIFEST_EVIDENCE:
        raise BaselineV3Error("V3 manifest evidence list is invalid or too large")
    if not isinstance(manifest.get("manifest_digest"), str):
        raise BaselineV3Error("V3 manifest digest is missing")
    if not isinstance(manifest.get("v2_manifest_digest"), str):
        raise BaselineV3Error("V3 parent manifest digest is missing")
    return root, manifest, parent


def _collected_entries(parent: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = parent["evidence"]
    entries: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    seen_ids: set[str] = set()
    for item in evidence:
        if not isinstance(item, dict):
            raise BaselineV3Error("V2 evidence record must be an object")
        if item.get("status") != "collected":
            continue
        path = _safe_relative_path(item.get("relative_path"))
        evidence_id = item.get("evidence_id")
        size = item.get("size_bytes")
        digest = item.get("sha256")
        if not isinstance(evidence_id, str) or not evidence_id:
            raise BaselineV3Error("Collected evidence has an invalid evidence ID")
        if evidence_id in seen_ids or path.casefold() in seen_paths:
            raise BaselineV3Error("Duplicate evidence IDs or paths are not permitted")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise BaselineV3Error("Collected evidence has an invalid size")
        if (
            not isinstance(digest, str)
            or len(digest) != _SHA256_LENGTH
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise BaselineV3Error("Collected evidence has an invalid SHA-256 digest")
        seen_ids.add(evidence_id)
        seen_paths.add(path.casefold())
        entries.append(
            {
                "evidence_id": evidence_id,
                "relative_path": path,
                "size_bytes": size,
                "sha256": digest,
            }
        )
    return sorted(entries, key=lambda item: item["relative_path"])


def _baseline_payload(
    manifest: dict[str, Any], parent: dict[str, Any], entries: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "hash_algorithm": "SHA-256",
        "case_id": parent["case"]["case_id"],
        "source_manifest_v3_digest": manifest["manifest_digest"],
        "source_manifest_v2_digest": manifest["v2_manifest_digest"],
        "entry_count": len(entries),
        "entries": entries,
    }


def _write_new_file(destination: str | Path, payload: bytes) -> Path:
    path = Path(destination).expanduser().absolute()
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def create_v3_baseline(collection: str | Path, output_path: str | Path) -> Path:
    """Create a digest-protected baseline from a validated V3 collection."""
    _, manifest, parent = _load_v3(collection)
    entries = _collected_entries(parent)
    baseline = _baseline_payload(manifest, parent, entries)
    baseline["baseline_digest"] = canonical_sha256(baseline)
    payload = canonical_json_bytes(baseline) + b"\n"
    if len(payload) > MAX_BASELINE_BYTES:
        raise BaselineV3Error("V3 baseline exceeds the maximum permitted size")
    return _write_new_file(output_path, payload)


def _load_baseline(path: str | Path) -> dict[str, Any]:
    source = Path(path).expanduser().absolute()
    if source.is_symlink() or not source.is_file():
        raise BaselineV3Error("Baseline must be an existing, non-symlink regular file")
    try:
        if source.stat().st_size > MAX_BASELINE_BYTES:
            raise BaselineV3Error("Baseline exceeds the maximum permitted size")
        with source.open("rb") as stream:
            raw = stream.read(MAX_BASELINE_BYTES + 1)
        if len(raw) > MAX_BASELINE_BYTES:
            raise BaselineV3Error("Baseline exceeds the maximum permitted size")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except BaselineV3Error:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BaselineV3Error("Baseline could not be read as valid JSON") from exc
    if not isinstance(data, dict):
        raise BaselineV3Error("Baseline root must be a JSON object")
    required = {
        "format",
        "schema_version",
        "hash_algorithm",
        "case_id",
        "source_manifest_v3_digest",
        "source_manifest_v2_digest",
        "entry_count",
        "entries",
        "baseline_digest",
    }
    if set(data) != required:
        raise BaselineV3Error("Baseline contains missing or unexpected fields")
    if data["format"] != FORMAT or data["schema_version"] != SCHEMA_VERSION:
        raise BaselineV3Error("Unsupported V3 baseline format or schema version")
    if data["hash_algorithm"] != "SHA-256":
        raise BaselineV3Error("Unsupported baseline hash algorithm")
    for field in ("case_id",):
        if not isinstance(data[field], str) or not data[field]:
            raise BaselineV3Error(f"Baseline {field} is invalid")
    for field in (
        "source_manifest_v3_digest",
        "source_manifest_v2_digest",
        "baseline_digest",
    ):
        value = data[field]
        if (
            not isinstance(value, str)
            or len(value) != _SHA256_LENGTH
            or any(char not in "0123456789abcdef" for char in value)
        ):
            raise BaselineV3Error(f"Baseline {field} is invalid")
    entries = data["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_MANIFEST_EVIDENCE:
        raise BaselineV3Error("Baseline entries are invalid or too large")
    if not isinstance(data["entry_count"], int) or isinstance(
        data["entry_count"], bool
    ):
        raise BaselineV3Error("Baseline entry count is invalid")
    if data["entry_count"] != len(entries):
        raise BaselineV3Error("Baseline entry count does not match entries")
    seen_paths: set[str] = set()
    seen_ids: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {
            "evidence_id",
            "relative_path",
            "size_bytes",
            "sha256",
        }:
            raise BaselineV3Error("Baseline contains an invalid evidence entry")
        path = _safe_relative_path(entry["relative_path"])
        evidence_id = entry["evidence_id"]
        size = entry["size_bytes"]
        digest = entry["sha256"]
        if not isinstance(evidence_id, str) or not evidence_id:
            raise BaselineV3Error("Baseline evidence ID is invalid")
        if evidence_id in seen_ids or path.casefold() in seen_paths:
            raise BaselineV3Error("Baseline contains duplicate evidence IDs or paths")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise BaselineV3Error("Baseline evidence size is invalid")
        if (
            not isinstance(digest, str)
            or len(digest) != _SHA256_LENGTH
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise BaselineV3Error("Baseline evidence digest is invalid")
        seen_ids.add(evidence_id)
        seen_paths.add(path.casefold())
    digest = data["baseline_digest"]
    unsigned = dict(data)
    unsigned.pop("baseline_digest")
    if canonical_sha256(unsigned) != digest:
        raise BaselineV3Error("Baseline digest verification failed")
    return data


def _hash_evidence(root: Path, relative_path: str) -> tuple[int, str]:
    path = _safe_relative_path(relative_path)
    current = root
    parts = PurePosixPath(path).parts
    for part in parts[:-1]:
        current = current / part
        if current.is_symlink() or not current.is_dir():
            raise FileNotFoundError(path)
    target = current / parts[-1]
    info = target.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise OSError("Evidence target is not a regular file")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    descriptor = os.open(target, flags)
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(descriptor, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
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
            if relative in _MANIFEST_NAMES:
                continue
            found.add(relative)
    return found


def compare_v3_baseline(
    baseline_path: str | Path, collection: str | Path
) -> dict[str, Any]:
    """Compare a V3 collection with a baseline using independent file hashes."""
    baseline = _load_baseline(baseline_path)
    root, manifest, parent = _load_v3(collection)
    if parent["case"]["case_id"] != baseline["case_id"]:
        raise BaselineV3Error("Baseline and collection case IDs do not match")

    baseline_entries = {item["relative_path"]: item for item in baseline["entries"]}
    current_entries_list = _collected_entries(parent)
    current_entries = {item["relative_path"]: item for item in current_entries_list}
    results: list[dict[str, Any]] = []
    checked_paths: set[str] = set()

    for relative_path, original in sorted(baseline_entries.items()):
        checked_paths.add(relative_path)
        current = current_entries.get(relative_path)
        if current is None:
            results.append({"relative_path": relative_path, "status": "REMOVED"})
            continue
        try:
            size, digest = _hash_evidence(root, relative_path)
        except FileNotFoundError:
            status = "MISSING"
            size = None
            digest = None
        except OSError as exc:
            status = "ERROR"
            size = None
            digest = None
            results.append(
                {"relative_path": relative_path, "status": status, "error": str(exc)}
            )
            continue
        else:
            status = (
                "PASS"
                if size == original["size_bytes"] and digest == original["sha256"]
                else "MODIFIED"
            )
        results.append(
            {
                "relative_path": relative_path,
                "status": status,
                "size_bytes": size,
                "sha256": digest,
            }
        )

    for relative_path, current in sorted(current_entries.items()):
        if relative_path in checked_paths:
            continue
        try:
            size, digest = _hash_evidence(root, relative_path)
        except FileNotFoundError:
            status = "MISSING"
            size = None
            digest = None
        except OSError as exc:
            results.append(
                {"relative_path": relative_path, "status": "ERROR", "error": str(exc)}
            )
            continue
        else:
            status = (
                "ADDED"
                if size == current["size_bytes"] and digest == current["sha256"]
                else "MODIFIED"
            )
        results.append(
            {
                "relative_path": relative_path,
                "status": status,
                "size_bytes": size,
                "sha256": digest,
            }
        )
        checked_paths.add(relative_path)

    for relative_path in sorted(_disk_files(root) - checked_paths):
        results.append({"relative_path": relative_path, "status": "UNEXPECTED"})

    counts: dict[str, int] = {}
    for item in results:
        status = item["status"]
        counts[status] = counts.get(status, 0) + 1
    failures = sum(count for status, count in counts.items() if status != "PASS")
    return {
        "format": "kasevra-baseline-comparison-v3",
        "baseline_digest": baseline["baseline_digest"],
        "source_manifest_v3_digest": baseline["source_manifest_v3_digest"],
        "current_manifest_v3_digest": manifest["manifest_digest"],
        "case_id": baseline["case_id"],
        "file_results": results,
        "summary": {
            **counts,
            "total": len(results),
            "overall_status": "PASS" if failures == 0 else "FAIL",
        },
        "limitations": [
            "A matching SHA-256 digest establishes byte consistency, not authenticity.",
            "This comparison does not independently establish provenance or custody.",
        ],
    }
