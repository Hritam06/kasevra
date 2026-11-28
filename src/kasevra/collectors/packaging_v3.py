"""Secure, portable, offline-verifiable V3 evidence packages."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

FORMAT = "kasevra-evidence-package-v1"
SCHEMA_VERSION = "3.0.0"
MANIFEST_NAME = "kasevra-package-manifest-v1.json"
CHUNK_SIZE = 1024 * 1024
MAX_ENTRIES = 100_000
MAX_TOTAL_SIZE = 2 * 1024 * 1024 * 1024
MAX_MANIFEST_SIZE = 16 * 1024 * 1024


class PackageError(ValueError):
    """Raised when an evidence package is unsafe or invalid."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            size += len(chunk)
            if size > MAX_TOTAL_SIZE:
                raise PackageError("Evidence file exceeds the package size limit")
            digest.update(chunk)
    return digest.hexdigest(), size


def _safe_member(name: str) -> bool:
    if not name or "\\" in name or "\x00" in name:
        return False
    path = PurePosixPath(name)
    return (
        not path.is_absolute()
        and all(part not in ("", ".", "..") for part in name.split("/"))
        and path.as_posix() == name
        and not (len(name) >= 2 and name[1] == ":")
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PackageError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _manifest_payload(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "hash_algorithm": "SHA-256",
        "entries": entries,
    }


def _check_output_parent(path: Path) -> None:
    if not path.parent.is_dir() or path.parent.is_symlink():
        raise PackageError("Output parent must be an existing non-symlink directory")
    current = path.parent
    while current != current.parent:
        if current.is_symlink():
            raise PackageError("Symlink in output parent path")
        current = current.parent


def create_evidence_package(
    source_directory: str | os.PathLike[str],
    output_path: str | os.PathLike[str],
) -> dict[str, Any]:
    """Create a ZIP package without modifying source evidence or overwriting output."""
    source = Path(source_directory).resolve(strict=True)
    output = Path(os.path.abspath(output_path))

    if not source.is_dir() or source.is_symlink():
        raise PackageError("Source must be a directory")
    _check_output_parent(output)
    if output == source or source in output.parents:
        raise PackageError("Package output cannot be inside the evidence source")
    if output == Path(source_directory):
        raise PackageError("Output path conflicts with source")

    files: list[tuple[str, Path]] = []
    for root, directories, filenames in os.walk(source, followlinks=False):
        root_path = Path(root)
        directories.sort()
        filenames.sort()
        for directory in directories:
            candidate = root_path / directory
            if candidate.is_symlink():
                raise PackageError(f"Symlink directory is not permitted: {candidate}")
            if not candidate.is_dir():
                raise PackageError(f"Unsupported directory entry: {candidate}")
        for filename in filenames:
            candidate = root_path / filename
            info = candidate.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise PackageError(f"Only regular files are permitted: {candidate}")
            relative = candidate.relative_to(source).as_posix()
            if relative == MANIFEST_NAME or not _safe_member(relative):
                raise PackageError(f"Reserved or unsafe evidence path: {relative}")
            files.append((relative, candidate))

    if len(files) > MAX_ENTRIES:
        raise PackageError("Evidence package contains too many files")

    entries: list[dict[str, Any]] = []
    total_size = 0
    for relative, path in files:
        digest, size = _digest_file(path)
        total_size += size
        if total_size > MAX_TOTAL_SIZE:
            raise PackageError("Evidence package exceeds the total size limit")
        entries.append({"path": relative, "size": size, "sha256": digest})

    entries.sort(key=lambda item: item["path"])
    payload = _manifest_payload(entries)
    manifest = {
        **payload,
        "manifest_sha256": hashlib.sha256(_canonical(payload)).hexdigest(),
    }
    manifest_bytes = _canonical(manifest)
    if len(manifest_bytes) > MAX_MANIFEST_SIZE:
        raise PackageError("Package manifest exceeds the size limit")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(output, flags, 0o600)
    try:
        with os.fdopen(fd, "w+b") as raw:
            with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for relative, path in files:
                    info = zipfile.ZipInfo(relative, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (stat.S_IFREG | 0o600) << 16
                    with (
                        path.open("rb") as source_stream,
                        archive.open(info, "w") as target,
                    ):
                        while chunk := source_stream.read(CHUNK_SIZE):
                            target.write(chunk)
                info = zipfile.ZipInfo(MANIFEST_NAME, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                archive.writestr(info, manifest_bytes)
            raw.flush()
            os.fsync(raw.fileno())
    except BaseException:
        try:
            output.unlink()
        except OSError:
            pass
        raise

    return {
        "status": "created",
        "format": FORMAT,
        "manifest_sha256": manifest["manifest_sha256"],
        "file_count": len(entries),
        "total_size": total_size,
        "output": str(output),
    }


def verify_evidence_package(
    package_path: str | os.PathLike[str],
) -> dict[str, Any]:
    """Verify package structure and every evidence digest without extracting files."""
    package = Path(package_path)
    if package.is_symlink() or not package.is_file():
        raise PackageError("Package must be a regular non-symlink file")

    try:
        with zipfile.ZipFile(package, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES + 1:
                raise PackageError("Package contains too many entries")

            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise PackageError("Duplicate archive entry detected")
            for info in infos:
                if not _safe_member(info.filename):
                    raise PackageError(f"Unsafe archive path: {info.filename}")
                mode = info.external_attr >> 16
                file_type = stat.S_IFMT(mode)
                if file_type not in (0, stat.S_IFREG):
                    raise PackageError(
                        f"Unsupported archive entry type: {info.filename}"
                    )
                if info.file_size < 0 or info.file_size > MAX_TOTAL_SIZE:
                    raise PackageError("Archive entry exceeds size limit")

            if MANIFEST_NAME not in names:
                raise PackageError("Package manifest is missing")

            manifest_info = archive.getinfo(MANIFEST_NAME)
            if manifest_info.file_size > MAX_MANIFEST_SIZE:
                raise PackageError("Package manifest exceeds size limit")
            manifest = json.loads(
                archive.read(MANIFEST_NAME),
                object_pairs_hook=_reject_duplicate_keys,
            )

            if not isinstance(manifest, dict):
                raise PackageError("Invalid package manifest")
            if (
                manifest.get("format") != FORMAT
                or manifest.get("schema_version") != SCHEMA_VERSION
                or manifest.get("hash_algorithm") != "SHA-256"
            ):
                raise PackageError("Unsupported package manifest format")

            entries = manifest.get("entries")
            if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
                raise PackageError("Invalid manifest entries")

            payload = _manifest_payload(entries)
            expected_manifest_digest = hashlib.sha256(_canonical(payload)).hexdigest()
            if manifest.get("manifest_sha256") != expected_manifest_digest:
                raise PackageError("Package manifest integrity check failed")

            expected: dict[str, dict[str, Any]] = {}
            total_size = 0
            for entry in entries:
                if not isinstance(entry, dict):
                    raise PackageError("Invalid manifest entry")
                name = entry.get("path")
                size = entry.get("size")
                digest = entry.get("sha256")
                if (
                    not isinstance(name, str)
                    or not _safe_member(name)
                    or name == MANIFEST_NAME
                    or name in expected
                    or not isinstance(size, int)
                    or isinstance(size, bool)
                    or size < 0
                    or not isinstance(digest, str)
                    or len(digest) != 64
                    or any(char not in "0123456789abcdef" for char in digest)
                ):
                    raise PackageError("Invalid or duplicate manifest entry")
                expected[name] = entry
                total_size += size
                if total_size > MAX_TOTAL_SIZE:
                    raise PackageError("Manifest exceeds total size limit")

            actual_names = set(names) - {MANIFEST_NAME}
            if actual_names != set(expected):
                raise PackageError("Archive contents do not match manifest")

            verified_size = 0
            for name, entry in expected.items():
                info = archive.getinfo(name)
                if info.file_size != entry["size"]:
                    raise PackageError(f"Evidence size mismatch: {name}")
                digest = hashlib.sha256()
                size = 0
                with archive.open(info, "r") as stream:
                    while chunk := stream.read(CHUNK_SIZE):
                        size += len(chunk)
                        if size > MAX_TOTAL_SIZE:
                            raise PackageError("Expanded package exceeds size limit")
                        digest.update(chunk)
                if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
                    raise PackageError(f"Evidence integrity check failed: {name}")
                verified_size += size

            return {
                "status": "verified",
                "format": FORMAT,
                "manifest_sha256": expected_manifest_digest,
                "file_count": len(expected),
                "total_size": verified_size,
                "network_accessed": False,
                "extracted": False,
            }
    except (
        zipfile.BadZipFile,
        KeyError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        raise PackageError(f"Invalid evidence package: {exc}") from exc
