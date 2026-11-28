"""Secure, offline-first V3 evidence storage."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Any

FORMAT = "kasevra-secure-evidence-storage-v3"
SCHEMA_VERSION = "3.0.0"
MANIFEST_NAME = "storage-manifest-v3.json"
DEFAULT_MAX_FILE_BYTES = 1024 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024


class SecureStorageV3Error(Exception):
    """Raised when secure evidence storage cannot be completed safely."""


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _manifest_digest(value: dict[str, Any]) -> str:
    unsigned = dict(value)
    unsigned.pop("manifest_sha256", None)
    return hashlib.sha256(_canonical_bytes(unsigned)).hexdigest()


def _duplicate_rejecting_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SecureStorageV3Error(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _absolute_without_symlink_components(path: Path) -> Path:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise SecureStorageV3Error(f"Symlink path component refused: {current}")
    return absolute


def _source_root(path: Path) -> Path:
    try:
        info = path.lstat()
    except OSError as exc:
        raise SecureStorageV3Error(f"Cannot inspect source: {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise SecureStorageV3Error(f"Symlink source refused: {path}")
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise SecureStorageV3Error(
            f"Only regular files and directories are allowed: {path}"
        )
    return path.absolute()


def _walk_selected(root: Path) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    if root.is_file():
        found.append((root, root.name))
        return found

    def walk(directory: Path, relative: Path) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise SecureStorageV3Error(
                f"Cannot enumerate source directory: {directory}"
            ) from exc
        with_entries = entries
        for entry in with_entries:
            item = Path(entry.path)
            try:
                info = item.lstat()
            except OSError as exc:
                raise SecureStorageV3Error(
                    f"Cannot inspect source entry: {item}"
                ) from exc
            if stat.S_ISLNK(info.st_mode):
                raise SecureStorageV3Error(f"Symlink source entry refused: {item}")
            child_relative = relative / entry.name
            if stat.S_ISDIR(info.st_mode):
                walk(item, child_relative)
            elif stat.S_ISREG(info.st_mode):
                found.append((item, child_relative.as_posix()))
            else:
                raise SecureStorageV3Error(f"Unsupported source file type: {item}")

    walk(root, Path())
    return found


def _safe_relative(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise SecureStorageV3Error("Invalid relative evidence path")
    candidate = Path(value)
    if candidate.is_absolute() or any(
        part in ("", ".", "..") for part in candidate.parts
    ):
        raise SecureStorageV3Error("Unsafe relative evidence path")
    if candidate.as_posix() != value:
        raise SecureStorageV3Error("Non-canonical relative evidence path")
    return value


def _open_source(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        current = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
        ):
            os.close(descriptor)
            raise SecureStorageV3Error(
                f"Source changed or is not a regular file: {path}"
            )
        return descriptor
    except SecureStorageV3Error:
        raise
    except OSError as exc:
        raise SecureStorageV3Error(f"Cannot safely open source file: {path}") from exc


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("Short write while saving storage manifest")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _copy_and_hash(source: Path, destination: Path, maximum: int) -> tuple[int, str]:
    source_fd = _open_source(source)
    destination_fd: int | None = None
    digest = hashlib.sha256()
    total = 0
    before = os.fstat(source_fd)
    try:
        if before.st_size > maximum:
            raise SecureStorageV3Error(
                f"Source exceeds configured size limit: {source}"
            )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        destination_fd = os.open(destination, flags, 0o600)
        while True:
            chunk = os.read(source_fd, CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > maximum:
                raise SecureStorageV3Error(
                    f"Source exceeds configured size limit: {source}"
                )
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(destination_fd, view)
                if written <= 0:
                    raise OSError("Short write while storing evidence")
                view = view[written:]
        after = os.fstat(source_fd)
        if total != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        ) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise SecureStorageV3Error(f"Source changed during acquisition: {source}")
        os.fsync(destination_fd)
        return total, digest.hexdigest()
    except SecureStorageV3Error:
        raise
    except OSError as exc:
        raise SecureStorageV3Error(f"Evidence storage failed for: {source}") from exc
    finally:
        if destination_fd is not None:
            os.close(destination_fd)
        os.close(source_fd)


def _disk_files(root: Path) -> set[str]:
    found: set[str] = set()

    def walk(directory: Path, relative: Path) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise SecureStorageV3Error(
                f"Cannot enumerate stored evidence: {directory}"
            ) from exc
        for entry in entries:
            item = Path(entry.path)
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise SecureStorageV3Error(f"Symlink in storage destination: {item}")
            child = relative / entry.name
            if stat.S_ISDIR(info.st_mode):
                walk(item, child)
            elif stat.S_ISREG(info.st_mode):
                found.add(child.as_posix())
            else:
                raise SecureStorageV3Error(f"Unsupported stored file type: {item}")

    walk(root, Path())
    found.discard(MANIFEST_NAME)
    return found


def store_evidence_v3(
    sources: Iterable[str | os.PathLike[str]],
    destination: str | os.PathLike[str],
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> Path:
    """Copy selected regular evidence files into a new protected directory."""
    if (
        isinstance(max_file_bytes, bool)
        or not isinstance(max_file_bytes, int)
        or max_file_bytes < 1
    ):
        raise SecureStorageV3Error("max_file_bytes must be a positive integer")

    selected = list(sources)
    if not selected:
        raise SecureStorageV3Error("At least one source must be explicitly selected")

    roots = [_source_root(Path(item)) for item in selected]
    if len({str(root) for root in roots}) != len(roots):
        raise SecureStorageV3Error("Duplicate source selection")

    target_input = Path(destination)
    if target_input.exists() or target_input.is_symlink():
        raise FileExistsError(f"Storage destination already exists: {target_input}")
    target = _absolute_without_symlink_components(target_input)
    parent = target.parent
    if not parent.is_dir():
        raise SecureStorageV3Error("Storage destination parent must already exist")

    for root in roots:
        resolved_root = root.resolve(strict=True)
        if target == resolved_root or resolved_root in target.parents:
            raise SecureStorageV3Error(
                "Storage destination must be outside selected sources"
            )

    entries: list[tuple[Path, str]] = []
    for root in roots:
        for source, relative in _walk_selected(root):
            relative = _safe_relative(relative)
            entries.append((source, relative))

    names = [relative for _, relative in entries]
    if len(names) != len(set(names)):
        raise SecureStorageV3Error("Selected sources produce colliding relative paths")

    target.mkdir(mode=0o700)
    try:
        records: list[dict[str, Any]] = []
        for source, relative in entries:
            safe_name = _safe_relative(relative)
            output = target.joinpath(*Path(safe_name).parts)
            output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            size, digest = _copy_and_hash(source, output, max_file_bytes)
            records.append({"path": safe_name, "size_bytes": size, "sha256": digest})

        manifest: dict[str, Any] = {
            "format": FORMAT,
            "schema_version": SCHEMA_VERSION,
            "storage_mode": "offline_copy",
            "network_accessed": False,
            "entries": records,
            "entry_count": len(records),
        }
        manifest["manifest_sha256"] = _manifest_digest(manifest)
        encoded = _canonical_bytes(manifest)
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise SecureStorageV3Error("Storage manifest exceeds maximum size")
        _write_exclusive(target / MANIFEST_NAME, encoded)
        return target
    except Exception:
        if target.exists() and not target.is_symlink():
            shutil.rmtree(target)
        raise


def _load_manifest(root: Path) -> dict[str, Any]:
    path = root / MANIFEST_NAME
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise SecureStorageV3Error(
                "Storage manifest must be a regular non-symlink file"
            )
        if info.st_size > MAX_MANIFEST_BYTES:
            raise SecureStorageV3Error("Storage manifest exceeds maximum size")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
                info.st_dev,
                info.st_ino,
            ):
                raise SecureStorageV3Error("Storage manifest changed while opening")
            chunks: list[bytes] = []
            remaining = MAX_MANIFEST_BYTES + 1
            while remaining:
                chunk = os.read(descriptor, min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(descriptor)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise SecureStorageV3Error("Storage manifest exceeds maximum size")
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_duplicate_rejecting_pairs
        )
    except SecureStorageV3Error:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SecureStorageV3Error("Cannot safely load storage manifest") from exc

    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise SecureStorageV3Error("Unsupported storage manifest format")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise SecureStorageV3Error("Unsupported storage manifest schema")
    if (
        data.get("storage_mode") != "offline_copy"
        or data.get("network_accessed") is not False
    ):
        raise SecureStorageV3Error("Invalid storage mode declaration")
    entries = data.get("entries")
    if not isinstance(entries, list) or data.get("entry_count") != len(entries):
        raise SecureStorageV3Error("Invalid storage manifest entries")
    if data.get("manifest_sha256") != _manifest_digest(data):
        raise SecureStorageV3Error("Storage manifest digest verification failed")

    seen: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            raise SecureStorageV3Error("Invalid storage manifest entry")
        name = _safe_relative(item.get("path"))
        if name in seen:
            raise SecureStorageV3Error("Duplicate storage manifest path")
        seen.add(name)
        size = item.get("size_bytes")
        digest = item.get("sha256")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise SecureStorageV3Error("Invalid stored evidence size")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise SecureStorageV3Error("Invalid stored evidence digest")
    return data


def verify_evidence_storage_v3(
    destination: str | os.PathLike[str],
) -> dict[str, Any]:
    """Independently verify the stored files against the protected storage manifest."""
    root = Path(destination)
    try:
        root_info = root.lstat()
    except OSError as exc:
        raise SecureStorageV3Error("Storage destination is unavailable") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise SecureStorageV3Error(
            "Storage destination must be a non-symlink directory"
        )

    manifest = _load_manifest(root)
    expected = {item["path"] for item in manifest["entries"]}
    actual = _disk_files(root)
    results: list[dict[str, Any]] = []

    for item in manifest["entries"]:
        name = item["path"]
        path = root.joinpath(*Path(name).parts)
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise SecureStorageV3Error(
                    "Stored path is not a regular non-symlink file"
                )
            descriptor = os.open(
                path,
                os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
            digest = hashlib.sha256()
            total = 0
            try:
                opened = os.fstat(descriptor)
                if not stat.S_ISREG(opened.st_mode) or (
                    opened.st_dev,
                    opened.st_ino,
                ) != (info.st_dev, info.st_ino):
                    raise SecureStorageV3Error("Stored file changed while opening")
                while True:
                    chunk = os.read(descriptor, CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    digest.update(chunk)
            finally:
                os.close(descriptor)
            status = (
                "PASS"
                if total == item["size_bytes"] and digest.hexdigest() == item["sha256"]
                else "MODIFIED"
            )
        except FileNotFoundError:
            status = "MISSING"
        except (OSError, SecureStorageV3Error):
            status = "ERROR"
        results.append({"path": name, "status": status})

    unexpected = sorted(actual - expected)
    for name in unexpected:
        results.append({"path": name, "status": "UNEXPECTED"})

    failed = sum(item["status"] != "PASS" for item in results)
    return {
        "format": "kasevra-storage-verification-report-v1",
        "overall_status": "PASS" if failed == 0 else "FAIL",
        "summary": {
            "expected_files": len(expected),
            "verified_files": sum(item["status"] == "PASS" for item in results),
            "failed_files": failed,
        },
        "file_results": results,
        "manifest_sha256": manifest["manifest_sha256"],
    }
